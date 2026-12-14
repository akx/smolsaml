from __future__ import annotations

import datetime
from collections.abc import Iterable

from cryptography import x509
from lxml import etree
from signxml import SignatureConfiguration, XMLVerifier
from signxml.exceptions import InvalidInput, InvalidSignature


class SignatureVerificationFailed(Exception):
    def __init__(self, message, errors: list[Exception]):
        super().__init__(f"{message}: {', '.join(str(e) for e in errors)}")
        self.errors = errors


def verify_xml_signature(
    xml: bytes,
    trusted_signing_certificates: Iterable[bytes],
    *,
    now: datetime.datetime | None = None,
) -> etree._Element:
    """
    Verify the XML signature in `xml` against any of the trusted (DER) certificates.

    The certificate must be valid (not expired, nor not valid yet) as of `now`,
    which defaults to the current time; a naive datetime is assumed to be in UTC.

    Returns the element that was covered by the signature (with the enveloped signature removed).
    Callers MUST only trust data read from this element,
    not from the original document, to avoid signature wrapping attacks.
    """
    certs = [
        x509.load_der_x509_certificate(cert) for cert in trusted_signing_certificates
    ]
    if not certs:
        raise ValueError("No trusted signing certificates provided")
    config = SignatureConfiguration(verification_time=now)
    errors: list[Exception] = []
    for cert in certs:
        try:
            result = XMLVerifier().verify(xml, x509_cert=cert, expect_config=config)
        except (InvalidInput, InvalidSignature) as e:
            errors.append(e)
            continue
        assert not isinstance(result, list)  # we don't pass expect_references
        if (signed_element := result.signed_xml) is not None:
            return signed_element
    raise SignatureVerificationFailed("Failed to verify XML signature", errors=errors)
