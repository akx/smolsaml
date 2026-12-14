import base64
import re

import pytest

from smolsaml.exceptions import (
    SAMLResponseValidationFailed,
    SAMLResponseVerificationFailed,
    SAMLSignatureVerificationFailed,
)
from smolsaml.login import process_saml_response
from smolsaml.models.idp_configuration import IDPConfiguration
from smolsaml.models.saml_name_id import SAMLNameID
from smolsaml.models.sp_configuration import SPConfiguration
from tests.conftest import get_issue_instant, metadata_response_fixture_pairs


@pytest.mark.parametrize(
    "metadata_path,response_path",
    metadata_response_fixture_pairs,
    ids=[path.stem for path, _ in metadata_response_fixture_pairs],
)
def test_verify_login_response(
    example_sp_configuration: SPConfiguration,
    metadata_path,
    response_path,
    monkeypatch,
):
    idp_configuration = IDPConfiguration.from_metadata_xml(metadata_path.read_text())
    if "google" in str(metadata_path):
        # Hack the ACS URL because Google (wisely) doesn't allow HTTP URLs
        # in production environments.
        monkeypatch.setattr(
            example_sp_configuration,
            "acs_url",
            example_sp_configuration.acs_url.replace("http", "https"),
        )

    saml_response = response_path.read_text()
    assert process_saml_response(
        idp_configuration=idp_configuration,
        sp_configuration=example_sp_configuration,
        saml_response=saml_response,
        now=get_issue_instant(saml_response),
    )


def test_keycloak_login_response(
    example_sp_configuration: SPConfiguration,
    keycloak_idp_configuration: IDPConfiguration,
    keycloak_saml_response: str,
):
    resp = process_saml_response(
        idp_configuration=keycloak_idp_configuration,
        sp_configuration=example_sp_configuration,
        saml_response=keycloak_saml_response,
        now=get_issue_instant(keycloak_saml_response),
    )
    assert resp.assertion
    assert resp.assertion.issuer == SAMLNameID(
        "http://127.0.0.1:8080/auth/realms/master"
    )
    assert resp.assertion.subject
    assert resp.assertion.subject.name_id == SAMLNameID(
        "G-580a44b3-c874-4cc5-b70e-d484cb49f9b5",
        format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    )
    assert len(resp.assertion.get_attribute_values()["Role"]) == 42 + 1


def _mangle_response(saml_response: str, fn) -> str:
    xml = base64.b64decode(saml_response).decode("utf-8")
    new_xml = fn(xml)
    assert new_xml != xml
    return base64.b64encode(new_xml.encode("utf-8")).decode("ascii")


def _tamper_name_id(xml: str) -> str:
    return xml.replace("G-580a44b3-c874-4cc5-b70e-d484cb49f9b5", "admin", 1)


def _strip_signature(xml: str) -> str:
    return re.sub(r"<dsig:Signature.+?</dsig:Signature>", "", xml, flags=re.S)


def _duplicate_assertion(xml: str) -> str:
    assertion = re.search(r"<saml:Assertion.+?</saml:Assertion>", xml, re.S)
    assert assertion
    return xml.replace(assertion.group(0), assertion.group(0) * 2)


@pytest.mark.parametrize(
    "mangler",
    [_tamper_name_id, _strip_signature, _duplicate_assertion],
)
def test_keycloak_login_response_mangled(
    example_sp_configuration: SPConfiguration,
    keycloak_idp_configuration: IDPConfiguration,
    keycloak_saml_response: str,
    mangler,
):
    with pytest.raises(SAMLSignatureVerificationFailed):
        process_saml_response(
            idp_configuration=keycloak_idp_configuration,
            sp_configuration=example_sp_configuration,
            saml_response=_mangle_response(keycloak_saml_response, mangler),
        )


def test_keycloak_login_response_invalid(
    example_sp_configuration: SPConfiguration,
    keycloak_idp_configuration: IDPConfiguration,
    keycloak_saml_response: str,
):
    with pytest.raises(SAMLResponseValidationFailed, match="InResponseTo") as ei:
        process_saml_response(
            idp_configuration=keycloak_idp_configuration,
            sp_configuration=example_sp_configuration,
            saml_response=keycloak_saml_response,
            request_id="not-the-right-request-id",
            now=get_issue_instant(keycloak_saml_response),
        )
    # The request ID is checked on both the response and the assertion.
    assert [str(e).partition(" InResponseTo ")[0] for e in ei.value.errors] == [
        "SAMLResponse",
        "SubjectConfirmationData",
    ]
    # Validation failures carry the (signature-verified) response...
    assert ei.value.saml_response.id == "ID_77b6b2d2-14b6-472a-9689-48e73bfe4936"
    # ... and are still catchable via the common base class.
    assert isinstance(ei.value, SAMLResponseVerificationFailed)
