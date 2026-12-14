"""
Tests against responses from other projects' test suites,
which (unlike our own synthetic ones) were not signed by the library we verify with.

See tests/fixtures/third-party/README.md for where the fixtures are from.
Their signing certificates will expire; everything here is validated as of
when the responses were issued, so that does not matter.
"""

import base64
import dataclasses
import datetime
import pathlib
from xml.etree import ElementTree

import pytest

from smolsaml.consts import SAML_BINDING_REDIRECT, XML_NAMESPACES
from smolsaml.exceptions import (
    SAMLResponseValidationFailed,
    SAMLSignatureVerificationFailed,
)
from smolsaml.login import process_saml_response
from smolsaml.models.idp_configuration import IDPConfiguration
from smolsaml.models.saml_name_id import SAMLNameID
from smolsaml.models.saml_response import SAMLResponse
from smolsaml.models.sp_configuration import SPConfiguration
from tests.conftest import fixtures_path

third_party_path = fixtures_path / "third-party"


@dataclasses.dataclass(frozen=True)
class Sample:
    path: pathlib.Path
    issuer: str
    sp_configuration: SPConfiguration
    now: datetime.datetime
    request_id: str | None
    name_id: SAMLNameID
    attribute_values: dict[str, list[str]]  # (some of) what the assertion has
    # If there is no metadata, the certificate embedded in the response is trusted.
    metadata_path: pathlib.Path | None = None

    def get_idp_configuration(self) -> IDPConfiguration:
        if self.metadata_path:
            return IDPConfiguration.from_metadata_xml(self.metadata_path.read_text())
        certificate_el = ElementTree.fromstring(self.path.read_bytes()).find(
            f".//{{{XML_NAMESPACES['ds']}}}X509Certificate"
        )
        assert certificate_el is not None and certificate_el.text
        idp_configuration = IDPConfiguration(entity_id=self.issuer)
        idp_configuration.replace_signing_key_descriptors([certificate_el.text])
        return idp_configuration

    def process(self, xml: bytes) -> SAMLResponse:
        return process_saml_response(
            idp_configuration=self.get_idp_configuration(),
            sp_configuration=self.sp_configuration,
            saml_response=base64.b64encode(xml).decode(),
            request_id=self.request_id,
            now=self.now,
        )


# Responses shaped like Microsoft Entra ID's, for each of its signing options
# (synthetic; from crewjam/saml)

ENTRA_PATH = third_party_path / "crewjam-saml"
ENTRA_METADATA_PATH = ENTRA_PATH / "TestSPCanHandleEntraIDResponse_IDPMetadata"
ENTRA_TENANT = "8c3a9b2e-4f1d-4e6a-9b7c-2d5e8f1a3c4b"
ENTRA_ISSUER = f"https://sts.windows.net/{ENTRA_TENANT}/"


def _entra_sample(
    variant: str,
    request_id: str | None = "id-4f6e2c9d8a7b1e3f5d0c2b4a6e8f1d3c5b7a9e0f",
) -> Sample:
    return Sample(
        path=ENTRA_PATH / f"TestSPCanHandleEntraIDResponse_{variant}",
        metadata_path=ENTRA_METADATA_PATH,
        issuer=ENTRA_ISSUER,
        sp_configuration=SPConfiguration(
            entity_id="https://sp.example.com/saml/metadata",
            acs_url="https://sp.example.com/saml/acs",
        ),
        now=datetime.datetime(2025, 6, 2, 15, 4, 6),
        request_id=request_id,
        name_id=SAMLNameID(
            "alice@contoso.example",
            format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        ),
        attribute_values={
            "http://schemas.microsoft.com/identity/claims/displayname": [
                "Alice Example",
            ],
            "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups": [
                "0f3b5d7e-1a2c-4e6f-8b9d-3c5e7f9a1b2d",
                "a7c9e1f3-5b7d-4f2a-8c4e-6d8f0a2c4e6b",
            ],
        },
    )


# An assertion-signed response from Keycloak's own tests

KEYCLOAK_SAMPLE = Sample(
    path=third_party_path / "keycloak" / "saml20-response-assertion-signed.xml",
    issuer="https://idp.local:8091/auth/realms/master",
    sp_configuration=SPConfiguration(
        entity_id="https://sp.local:8081/auth/realms/master",
        acs_url=(
            "https://sp.local:8081/auth/realms/master"
            "/broker/keycloak_idp_artifact/endpoint"
        ),
    ),
    now=datetime.datetime(2025, 2, 5, 13, 55, 10),
    request_id="ID_5c50fb09-3613-418a-a98f-97b76f1b8fee",
    name_id=SAMLNameID(
        "G-e5c3849d-0b29-4462-b404-1724c576f5a1",
        format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    ),
    attribute_values={
        "Role": [
            "manage-account",
            "uma_authorization",
            "manage-account-links",
            "default-roles-master",
            "offline_access",
            "view-profile",
        ],
    },
)

SAMPLES = [
    _entra_sample("assertion_signed"),
    _entra_sample("response_signed"),
    _entra_sample("response_and_assertion_signed"),
    _entra_sample("idp_initiated", request_id=None),
    KEYCLOAK_SAMPLE,
]

parametrize_samples = pytest.mark.parametrize(
    "sample",
    SAMPLES,
    ids=[sample.path.name for sample in SAMPLES],
)


@parametrize_samples
def test_response(sample: Sample):
    response = sample.process(sample.path.read_bytes())
    assert response.issuer == SAMLNameID(sample.issuer)
    assertion = response.assertion
    assert assertion
    assert assertion.issuer == SAMLNameID(sample.issuer)
    assert assertion.subject
    assert assertion.subject.name_id == sample.name_id
    attribute_values = assertion.get_attribute_values()
    for name, values in sample.attribute_values.items():
        assert attribute_values[name] == values


@parametrize_samples
def test_tampered_response(sample: Sample):
    xml = sample.path.read_bytes()
    tampered = xml.replace(sample.name_id.value.encode(), b"mallory")
    assert tampered != xml
    with pytest.raises(SAMLSignatureVerificationFailed, match="Digest mismatch"):
        sample.process(tampered)


def test_replayed_assertion():
    # Only the assertion is signed in this response, so the envelope around it
    # can be rewritten at will, e.g. to have it answer some other request.
    sample = KEYCLOAK_SAMPLE
    xml = sample.path.read_bytes()
    in_response_to = f'InResponseTo="{sample.request_id}"'.encode()
    assert xml.count(in_response_to) == 2  # the response's, then the assertion's
    replayed = xml.replace(in_response_to, b'InResponseTo="another-request"', 1)
    with pytest.raises(SAMLResponseValidationFailed) as ei:
        dataclasses.replace(sample, request_id="another-request").process(replayed)
    assert [str(error) for error in ei.value.errors] == [
        f"SubjectConfirmationData InResponseTo {sample.request_id!r} "
        "does not match request ID 'another-request'"
    ]


def test_entra_id_metadata():
    # The metadata uses a default namespace, and has a WS-Federation
    # RoleDescriptor (with a KeyDescriptor of its own) before the IDPSSODescriptor.
    idp_configuration = IDPConfiguration.from_metadata_xml(
        ENTRA_METADATA_PATH.read_text()
    )
    assert idp_configuration.entity_id == ENTRA_ISSUER
    assert idp_configuration.get_single_signon_service_url(SAML_BINDING_REDIRECT) == (
        f"https://login.microsoftonline.com/{ENTRA_TENANT}/saml2"
    )
    assert len(list(idp_configuration.get_signing_certificates())) == 1
