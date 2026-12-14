from __future__ import annotations

import datetime
from collections.abc import Iterable
from xml.etree import ElementTree

from lxml import etree

from smolsaml.consts import SAML_NS_ASSERTION, SAML_NS_PROTOCOL
from smolsaml.models.saml_assertion import SAMLAssertion
from smolsaml.models.saml_response import SAMLResponse
from smolsaml.signature import verify_xml_signature
from smolsaml.utils.xml import parse_to_dict

RESPONSE_TAG = f"{{{SAML_NS_PROTOCOL}}}Response"
ASSERTION_TAG = f"{{{SAML_NS_ASSERTION}}}Assertion"


def get_verified_saml_response(
    xml: bytes,
    trusted_signing_certificates: Iterable[bytes],
    *,
    now: datetime.datetime | None = None,
) -> SAMLResponse:
    """
    Verify the signature of a SAML response, and parse it using only signed data.

    The signing certificate must be valid as of `now` (by default, the current time).

    Either
    * the whole Response (e.g. Keycloak, Okta), or
    * the Assertion (e.g. Google)
    may be signed.

    In the latter case, the Response envelope is unsigned (as is allowed by the SAML spec),
    but assertion data is read from the signed element only.

    This means that everything on the returned response other than `assertion`
    (destination, issuer, InResponseTo, status, ...) is then untrusted data;
    `smolsaml.response_validation` validates the assertion on its own for that reason.
    """
    _check_document_structure(xml)
    signed_element = verify_xml_signature(xml, trusted_signing_certificates, now=now)
    signed_xml = etree.tostring(signed_element)
    if signed_element.tag == RESPONSE_TAG:
        return SAMLResponse.from_xml(signed_xml)
    if signed_element.tag == ASSERTION_TAG:
        response = SAMLResponse.from_xml(xml)
        assertion_el = parse_to_dict(signed_xml)["saml:Assertion"]
        response.assertion = SAMLAssertion.from_xml_dict(assertion_el)
        return response
    raise ValueError(f"Unexpected signed element {signed_element.tag!r}")


def _check_document_structure(xml: bytes) -> None:
    root = ElementTree.fromstring(xml)
    if root.tag != RESPONSE_TAG:
        raise ValueError(f"Expected root element to be a Response, got {root.tag!r}")
    n_assertions = sum(1 for _ in root.iter(ASSERTION_TAG))
    if n_assertions > 1:
        raise ValueError(f"Expected at most one Assertion, found {n_assertions}")
