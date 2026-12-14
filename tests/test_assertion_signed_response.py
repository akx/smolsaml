"""
Tests for responses where only the assertion is signed (as e.g. Google does),
so the response enveloping it is untrusted.
"""

import base64
import dataclasses
import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import XMLSigner, methods

from smolsaml.consts import (
    SAML_CM_BEARER,
    SAML_NAMEID_FORMAT_ENTITY,
    SAML_NS_ASSERTION,
    SAML_SUCCESS_STATUS,
)
from smolsaml.exceptions import SAMLResponseValidationFailed
from smolsaml.login import process_saml_response
from smolsaml.models.idp_configuration import IDPConfiguration
from smolsaml.models.saml_name_id import SAMLNameID
from smolsaml.models.sp_configuration import SPConfiguration
from smolsaml.utils.saml import to_saml_timestamp

# Long gone, and so is the validity period of the signer's certificate:
# everything is validated as of the `now` passed in, not the wall-clock time.
NOW = datetime.datetime(2026, 1, 1, 12, 0, 0)
IDP_ENTITY_ID = "https://idp.example.com/"
SP_CONFIGURATION = SPConfiguration(
    entity_id="https://sp.example.com/",
    acs_url="https://sp.example.com/acs",
)
REQUEST_ID = "request-1"


@dataclasses.dataclass(frozen=True)
class Signer:
    key: rsa.RSAPrivateKey
    certificate: x509.Certificate

    @property
    def idp_configuration(self) -> IDPConfiguration:
        idp_configuration = IDPConfiguration(entity_id=IDP_ENTITY_ID)
        der = self.certificate.public_bytes(serialization.Encoding.DER)
        idp_configuration.replace_signing_key_descriptors(
            [base64.b64encode(der).decode()]
        )
        return idp_configuration

    def sign(self, element: etree._Element) -> etree._Element:
        return XMLSigner(
            method=methods.enveloped,
            c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#",
        ).sign(element, key=self.key, cert=[self.certificate])


@pytest.fixture(scope="module")
def signer() -> Signer:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "smolsaml test IdP")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - datetime.timedelta(days=1))
        .not_valid_after(NOW + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return Signer(key=key, certificate=certificate)


def _subject_confirmation(
    *,
    method: str = SAML_CM_BEARER,
    recipient: str | None = SP_CONFIGURATION.acs_url,
    in_response_to: str | None = REQUEST_ID,
    not_on_or_after: datetime.datetime = NOW + datetime.timedelta(minutes=5),
) -> str:
    scd_attributes = {
        "NotOnOrAfter": to_saml_timestamp(not_on_or_after),
        "Recipient": recipient,
        "InResponseTo": in_response_to,
    }
    scd_attributes_xml = " ".join(
        f'{name}="{value}"' for name, value in scd_attributes.items() if value
    )
    return (
        f'<saml:SubjectConfirmation Method="{method}">'
        f"<saml:SubjectConfirmationData {scd_attributes_xml}/>"
        f"</saml:SubjectConfirmation>"
    )


def _build_response(
    signer: Signer,
    *,
    assertion_issuer: str = IDP_ENTITY_ID,
    issuer_format: str | None = None,
    subject_confirmation_method: str = SAML_CM_BEARER,
    recipient: str | None = SP_CONFIGURATION.acs_url,
    assertion_in_response_to: str | None = REQUEST_ID,
    subject_confirmations: list[str] | None = None,
) -> str:
    """
    Build a response where the IdP has signed the assertion according to
    the `assertion_*`, `subject_confirmation_method` and `recipient` arguments,
    or with the given `subject_confirmations` instead of the single one those describe.
    `issuer_format` is the Format of both Issuer elements (Okta sets it; most don't).

    The (unsigned) response envelope is whatever an attacker would like it to be,
    i.e. always what the SP expects.
    """
    issue_instant = to_saml_timestamp(NOW)
    not_on_or_after = to_saml_timestamp(NOW + datetime.timedelta(minutes=5))
    if subject_confirmations is None:
        subject_confirmations = [
            _subject_confirmation(
                method=subject_confirmation_method,
                recipient=recipient,
                in_response_to=assertion_in_response_to,
            )
        ]
    issuer_attributes_xml = f'Format="{issuer_format}"' if issuer_format else ""
    xml = f"""
<samlp:Response
    xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
    ID="response-1" Version="2.0" IssueInstant="{issue_instant}"
    Destination="{SP_CONFIGURATION.acs_url}" InResponseTo="{REQUEST_ID}">
  <saml:Issuer {issuer_attributes_xml}>{IDP_ENTITY_ID}</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="{SAML_SUCCESS_STATUS}"/></samlp:Status>
  <saml:Assertion ID="assertion-1" Version="2.0" IssueInstant="{issue_instant}">
    <saml:Issuer {issuer_attributes_xml}>{assertion_issuer}</saml:Issuer>
    <saml:Subject>
      <saml:NameID>bob</saml:NameID>
      {"".join(subject_confirmations)}
    </saml:Subject>
    <saml:Conditions NotOnOrAfter="{not_on_or_after}">
      <saml:AudienceRestriction>
        <saml:Audience>{SP_CONFIGURATION.entity_id}</saml:Audience>
      </saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="{issue_instant}"/>
  </saml:Assertion>
</samlp:Response>
""".strip()
    response = etree.fromstring(xml)
    assertion = response.find(f"{{{SAML_NS_ASSERTION}}}Assertion")
    assert assertion is not None
    response.replace(assertion, signer.sign(assertion))
    return base64.b64encode(etree.tostring(response)).decode()


def _process(signer: Signer, saml_response: str):
    return process_saml_response(
        idp_configuration=signer.idp_configuration,
        sp_configuration=SP_CONFIGURATION,
        saml_response=saml_response,
        request_id=REQUEST_ID,
        now=NOW,
    )


def test_assertion_signed_response(signer: Signer):
    response = _process(signer, _build_response(signer))
    assert response.assertion
    assert response.assertion.subject
    assert response.assertion.subject.name_id == SAMLNameID("bob")
    assert response.assertion.issuer == SAMLNameID(IDP_ENTITY_ID)


def test_okta_like_assertion_issuer_with_format(signer: Signer):
    # Okta sets Format on its Issuer elements, so they aren't bare text.
    saml_response = _build_response(signer, issuer_format=SAML_NAMEID_FORMAT_ENTITY)
    response = _process(signer, saml_response)
    assert response.assertion
    for issuer in (response.issuer, response.assertion.issuer):
        assert issuer == SAMLNameID(IDP_ENTITY_ID, format=SAML_NAMEID_FORMAT_ENTITY)


@pytest.mark.parametrize(
    "kwargs,expected_error",
    [
        # An assertion issued for another request, replayed with a rewritten envelope
        (
            {"assertion_in_response_to": "request-0"},
            "SubjectConfirmationData InResponseTo 'request-0' does not match",
        ),
        (
            {"assertion_in_response_to": None},
            "SubjectConfirmationData InResponseTo None does not match",
        ),
        # An assertion issued for delivery somewhere else
        (
            {"recipient": "https://other.example.com/acs"},
            "SubjectConfirmationData recipient 'https://other.example.com/acs' "
            "does not match",
        ),
        ({"recipient": None}, "SubjectConfirmationData recipient None does not match"),
        (
            {"assertion_issuer": "https://other-idp.example.com/"},
            "Assertion issuer 'https://other-idp.example.com/' does not match",
        ),
        (
            {
                "subject_confirmation_method": (
                    "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches"
                )
            },
            "Assertion has no bearer SubjectConfirmation",
        ),
    ],
)
def test_assertion_signed_response_not_for_us(
    signer: Signer,
    kwargs: dict,
    expected_error: str,
):
    with pytest.raises(SAMLResponseValidationFailed) as ei:
        _process(signer, _build_response(signer, **kwargs))
    assert len(ei.value.errors) == 1
    assert expected_error in str(ei.value.errors[0])


def test_any_one_bearer_subject_confirmation_suffices(signer: Signer):
    ours = _subject_confirmation()
    for_someone_else = _subject_confirmation(
        recipient="https://other.example.com/acs",
        in_response_to="request-0",
    )
    for subject_confirmations in ([ours, for_someone_else], [for_someone_else, ours]):
        saml_response = _build_response(
            signer,
            subject_confirmations=subject_confirmations,
        )
        assert _process(signer, saml_response).assertion


def test_one_bearer_subject_confirmation_must_pass_every_check(signer: Signer):
    # Each of the checks passes for two of these, but none of these passes them all.
    subject_confirmations = [
        _subject_confirmation(not_on_or_after=NOW - datetime.timedelta(hours=1)),
        _subject_confirmation(recipient="https://other.example.com/acs"),
        _subject_confirmation(in_response_to="request-0"),
    ]
    saml_response = _build_response(signer, subject_confirmations=subject_confirmations)
    with pytest.raises(SAMLResponseValidationFailed) as ei:
        _process(signer, saml_response)
    assert [str(e).split(" ")[1] for e in ei.value.errors] == [
        "has",  # expired
        "recipient",
        "InResponseTo",
    ]
