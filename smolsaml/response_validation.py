from __future__ import annotations

import datetime
from collections.abc import Iterable
from typing import Any

from smolsaml.consts import SAML_CM_BEARER, SAML_SUCCESS_STATUS
from smolsaml.models.idp_configuration import IDPConfiguration
from smolsaml.models.saml_assertion import SAMLAssertion
from smolsaml.models.saml_response import SAMLResponse
from smolsaml.models.sp_configuration import SPConfiguration
from smolsaml.models.utils import listify, tagify_bare_text
from smolsaml.utils.saml import from_saml_timestamp


def get_saml_response_validation_errors(
    *,
    idp_configuration: IDPConfiguration,
    sp_configuration: SPConfiguration,
    saml_response: SAMLResponse,
    request_id: str | None,
    now: datetime.datetime,
) -> Iterable[Exception]:
    """
    Validate a (signature-verified) SAML response.

    `now` must be a naive UTC datetime.
    """
    if saml_response.status != SAML_SUCCESS_STATUS:
        yield ValueError(f"SAML response status {saml_response.status} is not success")
    if saml_response.destination != sp_configuration.acs_url:
        yield ValueError(
            f"SAMLResponse destination {saml_response.destination!r} "
            f"does not match ACS URL {sp_configuration.acs_url!r}"
        )
    if not saml_response.check_issuer(idp_configuration.entity_id):
        yield ValueError(
            f"SAMLResponse issuer {saml_response.issuer!r} "
            f"does not match IDP entity ID {idp_configuration.entity_id!r}"
        )
    if request_id and saml_response.in_response_to != request_id:
        yield ValueError(
            f"SAMLResponse InResponseTo {saml_response.in_response_to} "
            f"does not match request ID {request_id!r}"
        )
    if saml_response.assertion:
        yield from get_saml_assertion_validation_errors(
            sp_configuration=sp_configuration,
            assertion=saml_response.assertion,
            now=now,
        )


def get_saml_assertion_validation_errors(
    *,
    sp_configuration: SPConfiguration,
    assertion: SAMLAssertion,
    now: datetime.datetime,
) -> Iterable[Exception]:
    conditions = assertion.raw_conditions or {}
    yield from _get_audience_errors(conditions, sp_configuration.entity_id)

    # Time validity is checked on the assertion's Conditions,
    # and on the SubjectConfirmationData of any bearer subject confirmations.
    windows = [("Conditions", conditions)]
    raw_subject_confirmations = (
        assertion.subject.raw_subject_confirmation if assertion.subject else None
    )
    for sc in listify(raw_subject_confirmations or []):
        if isinstance(sc, dict) and sc.get("@Method") == SAML_CM_BEARER:
            scd = tagify_bare_text(sc.get("saml:SubjectConfirmationData") or {})
            windows.append(("SubjectConfirmationData", scd))
    for name, element in windows:
        yield from _get_time_window_errors(
            name,
            element,
            now=now,
            skew=sp_configuration.allowed_clock_skew,
        )
    # Refuse assertions that would be valid forever.
    if not any("@NotOnOrAfter" in element for _, element in windows):
        yield ValueError("Assertion has no expiry (NotOnOrAfter)")


def _get_audience_errors(conditions: dict[str, Any], entity_id: str):
    # "If multiple <AudienceRestriction> elements are included in a single assertion,
    #  then each MUST be evaluated independently. The <Audience> elements within
    #  a single <AudienceRestriction> element are effectively OR-ed."
    # (We additionally require there to be at least one restriction.)
    restrictions = listify(conditions.get("saml:AudienceRestriction") or [])
    if not restrictions:
        yield ValueError("Assertion has no AudienceRestriction")
    for restriction in restrictions:
        audiences = [
            tagify_bare_text(audience).get("#text")
            for audience in listify((restriction or {}).get("saml:Audience") or [])
        ]
        if entity_id not in audiences:
            yield ValueError(
                f"Assertion audiences {audiences!r} do not include "
                f"SP entity ID {entity_id!r}"
            )


def _get_time_window_errors(
    name: str,
    element: dict[str, Any],
    *,
    now: datetime.datetime,
    skew: datetime.timedelta,
) -> Iterable[Exception]:
    try:
        not_before = _get_timestamp(element, "@NotBefore")
        not_on_or_after = _get_timestamp(element, "@NotOnOrAfter")
    except Exception as e:
        yield ValueError(f"Could not parse {name} validity period: {e!r}")
        return
    if not_before and now + skew < not_before:
        yield ValueError(f"{name} not valid yet (NotBefore={not_before}, now={now})")
    if not_on_or_after and now - skew >= not_on_or_after:
        yield ValueError(
            f"{name} has expired (NotOnOrAfter={not_on_or_after}, now={now})"
        )


def _get_timestamp(element: dict[str, Any], key: str) -> datetime.datetime | None:
    value = element.get(key)
    return from_saml_timestamp(value) if value else None
