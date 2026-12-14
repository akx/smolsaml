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
            idp_configuration=idp_configuration,
            sp_configuration=sp_configuration,
            assertion=saml_response.assertion,
            request_id=request_id,
            now=now,
        )


def get_saml_assertion_validation_errors(
    *,
    idp_configuration: IDPConfiguration,
    sp_configuration: SPConfiguration,
    assertion: SAMLAssertion,
    request_id: str | None,
    now: datetime.datetime,
) -> Iterable[Exception]:
    """
    Validate a (signature-verified) SAML assertion.

    An IdP may sign only the assertion, and not the response enveloping it.
    In that case nothing on the response itself can be trusted,
    so everything that ties the assertion to this IdP,
    this SP and this request (issuer, recipient, InResponseTo) is checked on the assertion as well.
    """
    yield from _get_issuer_errors(assertion, idp_configuration.entity_id)
    conditions = assertion.raw_conditions or {}
    yield from _get_audience_errors(conditions, sp_configuration.entity_id)
    yield from _get_time_window_errors(
        "Conditions",
        conditions,
        now=now,
        skew=sp_configuration.allowed_clock_skew,
    )

    # "The assertion MUST contain at least one <SubjectConfirmation> element with a
    #  Method of urn:oasis:names:tc:SAML:2.0:cm:bearer" (SAML 2.0 Profiles, 4.1.4.2),
    # and "if more than one subject confirmation is provided, then satisfying any one
    # of them is sufficient to confirm the subject" (SAML 2.0 Core, 2.4.1).
    # One and the same confirmation must pass all of the checks, though.
    confirmations = [
        (
            scd,
            list(
                _get_subject_confirmation_data_errors(
                    scd,
                    acs_url=sp_configuration.acs_url,
                    request_id=request_id,
                    now=now,
                    skew=sp_configuration.allowed_clock_skew,
                )
            ),
        )
        for scd in _get_bearer_subject_confirmation_datas(assertion)
    ]
    satisfied = [scd for scd, errors in confirmations if not errors]
    if not confirmations:
        yield ValueError("Assertion has no bearer SubjectConfirmation")
    elif not satisfied:
        for _, errors in confirmations:
            yield from errors

    # Refuse assertions that would be valid forever.
    expiring = [conditions, *(satisfied or [scd for scd, _ in confirmations])]
    if not any("@NotOnOrAfter" in element for element in expiring):
        yield ValueError("Assertion has no expiry (NotOnOrAfter)")


def _get_issuer_errors(assertion: SAMLAssertion, entity_id: str) -> Iterable[Exception]:
    if assertion.issuer.value != entity_id:
        yield ValueError(
            f"Assertion issuer {assertion.issuer.value!r} "
            f"does not match IDP entity ID {entity_id!r}"
        )


def _get_bearer_subject_confirmation_datas(
    assertion: SAMLAssertion,
) -> Iterable[dict[str, Any]]:
    raw_subject_confirmations = (
        assertion.subject.raw_subject_confirmation if assertion.subject else None
    )
    for sc in listify(raw_subject_confirmations or []):
        if isinstance(sc, dict) and sc.get("@Method") == SAML_CM_BEARER:
            yield tagify_bare_text(sc.get("saml:SubjectConfirmationData") or {})


def _get_subject_confirmation_data_errors(
    scd: dict[str, Any],
    *,
    acs_url: str,
    request_id: str | None,
    now: datetime.datetime,
    skew: datetime.timedelta,
) -> Iterable[Exception]:
    # A bearer confirmation's <SubjectConfirmationData> has "a Recipient attribute
    # containing the service provider's assertion consumer service URL" and,
    # for a solicited response, an InResponseTo attribute, along with its own
    # validity period. (SAML 2.0 Profiles, 4.1.4.2)
    recipient = scd.get("@Recipient")
    if recipient != acs_url:
        yield ValueError(
            f"SubjectConfirmationData recipient {recipient!r} "
            f"does not match ACS URL {acs_url!r}"
        )
    in_response_to = scd.get("@InResponseTo")
    if request_id and in_response_to != request_id:
        yield ValueError(
            f"SubjectConfirmationData InResponseTo {in_response_to!r} "
            f"does not match request ID {request_id!r}"
        )
    yield from _get_time_window_errors(
        "SubjectConfirmationData", scd, now=now, skew=skew
    )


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
