import pytest

from smolsaml.consts import SAML_NS_ASSERTION, SAML_NS_PROTOCOL, XML_NAMESPACES
from smolsaml.models.saml_attribute import SAMLAttribute
from smolsaml.models.saml_name_id import SAMLNameID
from smolsaml.models.saml_response import SAMLResponse
from smolsaml.models.saml_status import SAMLStatus
from smolsaml.utils.xml import parse_to_dict
from tests.conftest import fixtures_path


def test_adfs_response_with_no_assertion() -> None:
    xml = (fixtures_path / "adfs-response-with-no-assertion.xml").read_text()
    r = SAMLResponse.from_xml(xml)
    assert not r.assertion
    assert r.status == "urn:oasis:names:tc:SAML:2.0:status:Responder"


def test_response_with_status_text() -> None:
    xml = (fixtures_path / "response-with-status-text.xml").read_text()
    r = SAMLResponse.from_xml(xml)
    assert not r.assertion
    status = r.status
    assert status.code == "urn:oasis:names:tc:SAML:2.0:status:Requester"
    assert status.message
    assert status.message.startswith("Unable to satisfy the requested subject")


def test_response_with_complex_status() -> None:
    xml = (fixtures_path / "response-with-complex-status.xml").read_text()
    r = SAMLResponse.from_xml(xml)
    assert not r.assertion
    status = r.status
    assert status.code == "urn:oasis:names:tc:SAML:2.0:status:Responder"
    assert status.message == "Authentication Failed"
    assert status.secondary_codes == ["urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"]
    assert status.detail == {
        "Cause": "org.sourceid.websso.profiles.idp.FailedAuthnSsoException"
    }


def test_status_equality() -> None:
    a = SAMLStatus(code="x", message="m")
    assert a == SAMLStatus(code="x", message="m")
    assert a != SAMLStatus(code="x", message="other")
    assert a == "x"  # legacy
    assert a != "y"


def test_name_id_equality() -> None:
    a = SAMLNameID(value="x", format="f")
    assert a != "x"  # not a string; compare `.value`
    assert {a: 1}[SAMLNameID(value="x", format="f")] == 1  # hashable


def test_status_str() -> None:
    xml = (fixtures_path / "response-with-complex-status.xml").read_text()
    status_str = str(SAMLResponse.from_xml(xml).status)
    for bit in (
        "urn:oasis:names:tc:SAML:2.0:status:Responder",
        "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed",
        "Authentication Failed",
    ):
        assert bit in status_str


def test_status_message_edge_cases() -> None:
    code = {"@Value": "x"}
    empty = {"samlp:StatusCode": code, "samlp:StatusMessage": None}
    assert SAMLStatus.from_xml_value(empty).message is None
    with_attrs = {
        "samlp:StatusCode": code,
        "samlp:StatusMessage": {"@foo": "bar", "#text": "hello"},
    }
    assert SAMLStatus.from_xml_value(with_attrs).message == "hello"


def test_status_without_code_raises() -> None:
    with pytest.raises(ValueError, match="no StatusCode"):
        SAMLStatus.from_xml_value({"samlp:StatusMessage": "hi"})


@pytest.mark.parametrize(
    "values_xml,expected_values,expected_types",
    [
        ("<saml:AttributeValue/>", [None], [None]),
        ('<saml:AttributeValue xsi:type="xs:string"/>', [None], ["xs:string"]),
        (
            "<saml:AttributeValue>a</saml:AttributeValue><saml:AttributeValue/>",
            ["a", None],
            [None, None],
        ),
        ("", [], []),
    ],
)
def test_attribute_empty_values(values_xml, expected_values, expected_types) -> None:
    xml = (
        f'<saml:Attribute xmlns:saml="{SAML_NS_ASSERTION}" '
        f'xmlns:xsi="{XML_NAMESPACES["xsi"]}" Name="x">{values_xml}</saml:Attribute>'
    )
    attribute = SAMLAttribute.from_xml_value(parse_to_dict(xml)["saml:Attribute"])
    assert attribute.name == "x"
    assert attribute.values == expected_values
    assert attribute.types == expected_types


def test_parse_to_dict_ignores_namespace_declarations() -> None:
    xml = (
        f'<samlp:Response xmlns:samlp="{SAML_NS_PROTOCOL}">'
        f'<Issuer xmlns="{SAML_NS_ASSERTION}">https://idp.example.com</Issuer>'
        "</samlp:Response>"
    )
    assert parse_to_dict(xml) == {
        "samlp:Response": {"saml:Issuer": "https://idp.example.com"},
    }


@pytest.mark.parametrize(
    "xml",
    [
        '<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>',
        "<!DOCTYPE a><a/>",
    ],
)
def test_parse_to_dict_rejects_dtds(xml: str) -> None:
    with pytest.raises(ValueError, match="DTD"):
        parse_to_dict(xml)
