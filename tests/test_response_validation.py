import copy
import dataclasses
import datetime

import pytest
from cryptography import x509

from smolsaml.exceptions import (
    SAMLResponseValidationFailed,
    SAMLSignatureVerificationFailed,
)
from smolsaml.login import process_saml_response
from smolsaml.models.idp_configuration import IDPConfiguration
from smolsaml.models.saml_response import SAMLResponse
from smolsaml.models.sp_configuration import SPConfiguration
from smolsaml.response_validation import get_saml_response_validation_errors
from tests.conftest import get_issue_instant

MINUTE = datetime.timedelta(minutes=1)


@pytest.fixture()
def keycloak_verified_response(
    example_sp_configuration: SPConfiguration,
    keycloak_idp_configuration: IDPConfiguration,
    keycloak_saml_response: str,
) -> SAMLResponse:
    return process_saml_response(
        idp_configuration=keycloak_idp_configuration,
        sp_configuration=example_sp_configuration,
        saml_response=keycloak_saml_response,
        now=get_issue_instant(keycloak_saml_response),
    )


@pytest.mark.parametrize(
    "offset,message",
    [
        (-10 * MINUTE, "not valid yet"),
        (+10 * MINUTE, "has expired"),
    ],
)
def test_time_validity(
    example_sp_configuration: SPConfiguration,
    keycloak_idp_configuration: IDPConfiguration,
    keycloak_saml_response: str,
    offset: datetime.timedelta,
    message: str,
):
    with pytest.raises(SAMLResponseValidationFailed, match=message):
        process_saml_response(
            idp_configuration=keycloak_idp_configuration,
            sp_configuration=example_sp_configuration,
            saml_response=keycloak_saml_response,
            now=get_issue_instant(keycloak_saml_response) + offset,
        )


def test_time_validity_clock_skew(
    example_sp_configuration: SPConfiguration,
    keycloak_idp_configuration: IDPConfiguration,
    keycloak_saml_response: str,
):
    # The fixture's validity period is (issue instant - 2s, issue instant + 58s).
    now = get_issue_instant(keycloak_saml_response) + 2 * MINUTE
    with pytest.raises(SAMLResponseValidationFailed, match="has expired"):
        process_saml_response(
            idp_configuration=keycloak_idp_configuration,
            sp_configuration=dataclasses.replace(
                example_sp_configuration,
                allowed_clock_skew=datetime.timedelta(0),
            ),
            saml_response=keycloak_saml_response,
            now=now,
        )
    assert process_saml_response(
        idp_configuration=keycloak_idp_configuration,
        sp_configuration=example_sp_configuration,  # default skew
        saml_response=keycloak_saml_response,
        now=now,
    )


def test_signing_certificate_validity_period(
    example_sp_configuration: SPConfiguration,
    keycloak_idp_configuration: IDPConfiguration,
    keycloak_saml_response: str,
):
    (der,) = keycloak_idp_configuration.get_signing_certificates()
    certificate = x509.load_der_x509_certificate(der)
    # The response is long expired by then too, but we don't get that far.
    with pytest.raises(SAMLSignatureVerificationFailed, match="has expired"):
        process_saml_response(
            idp_configuration=keycloak_idp_configuration,
            sp_configuration=example_sp_configuration,
            saml_response=keycloak_saml_response,
            now=certificate.not_valid_after_utc + MINUTE,
        )


def test_timezone_aware_now(
    example_sp_configuration: SPConfiguration,
    keycloak_idp_configuration: IDPConfiguration,
    keycloak_saml_response: str,
):
    helsinki = datetime.timezone(datetime.timedelta(hours=2))
    now = (
        get_issue_instant(keycloak_saml_response)
        .replace(tzinfo=datetime.UTC)
        .astimezone(helsinki)
    )
    assert process_saml_response(
        idp_configuration=keycloak_idp_configuration,
        sp_configuration=example_sp_configuration,
        saml_response=keycloak_saml_response,
        now=now,
    )


def test_wrong_audience(
    example_sp_configuration: SPConfiguration,
    keycloak_idp_configuration: IDPConfiguration,
    keycloak_saml_response: str,
):
    with pytest.raises(SAMLResponseValidationFailed, match="audiences"):
        process_saml_response(
            idp_configuration=keycloak_idp_configuration,
            sp_configuration=dataclasses.replace(
                example_sp_configuration,
                entity_id="https://some-other-sp.example.com/",
            ),
            saml_response=keycloak_saml_response,
            now=get_issue_instant(keycloak_saml_response),
        )


def _get_errors(response, sp_configuration, idp_configuration, now) -> list[str]:
    return [
        str(e)
        for e in get_saml_response_validation_errors(
            idp_configuration=idp_configuration,
            sp_configuration=sp_configuration,
            saml_response=response,
            request_id=None,
            now=now,
        )
    ]


def _mangle_assertion(response: SAMLResponse, fn) -> SAMLResponse:
    response = copy.deepcopy(response)
    assert response.assertion
    fn(response.assertion)
    return response


def _drop_audience_restriction(assertion):
    del assertion.raw_conditions["saml:AudienceRestriction"]


def _drop_expiries(assertion):
    del assertion.raw_conditions["@NotOnOrAfter"]
    del assertion.subject.raw_subject_confirmation["saml:SubjectConfirmationData"][
        "@NotOnOrAfter"
    ]


def _drop_conditions_expiry(assertion):
    del assertion.raw_conditions["@NotOnOrAfter"]


def _only_expire_for_someone_else(assertion):
    # The only expiry there is is on a subject confirmation that isn't for us.
    del assertion.raw_conditions["@NotOnOrAfter"]
    ours = assertion.subject.raw_subject_confirmation
    for_someone_else = copy.deepcopy(ours)
    for_someone_else["saml:SubjectConfirmationData"]["@Recipient"] = "https://other/"
    del ours["saml:SubjectConfirmationData"]["@NotOnOrAfter"]
    assertion.subject.raw_subject_confirmation = [ours, for_someone_else]


@pytest.mark.parametrize(
    "mangler,expected_error",
    [
        (_drop_audience_restriction, "no AudienceRestriction"),
        (_drop_expiries, "no expiry"),
        (_drop_conditions_expiry, None),  # SubjectConfirmationData expiry suffices
        (_only_expire_for_someone_else, "no expiry"),
    ],
)
def test_assertion_validation(
    keycloak_verified_response: SAMLResponse,
    example_sp_configuration: SPConfiguration,
    keycloak_idp_configuration: IDPConfiguration,
    mangler,
    expected_error: str | None,
):
    response = _mangle_assertion(keycloak_verified_response, mangler)
    errors = _get_errors(
        response,
        example_sp_configuration,
        keycloak_idp_configuration,
        now=response.issue_instant,
    )
    if expected_error:
        assert len(errors) == 1
        assert expected_error in errors[0]
    else:
        assert not errors
