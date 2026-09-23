from __future__ import annotations

from smolsaml.models.saml_response import SAMLResponse


class SAMLResponseVerificationFailed(Exception):
    """
    Base class for SAML response verification failures.
    """

    # This could be an ExceptionGroup when targeting Python 3.11+.

    def __init__(self, msg, errors: list[Exception]) -> None:
        super().__init__(f"{msg}: {', '.join(str(e) for e in errors)}")
        self.errors = errors


class SAMLSignatureVerificationFailed(SAMLResponseVerificationFailed):
    """
    The response's signature could not be verified.

    The contents of the response are untrusted, so no parsed response is provided.
    """


class SAMLResponseValidationFailed(SAMLResponseVerificationFailed):
    """
    The response's signature is valid, but the response is not acceptable
    (e.g. it has a non-success status, or is for a different ACS URL or request).

    The (signature-verified) response is available as `saml_response`,
    e.g. for inspecting the status of an IdP error response.
    """

    def __init__(
        self,
        msg,
        saml_response: SAMLResponse,
        errors: list[Exception],
    ) -> None:
        super().__init__(msg, errors=errors)
        self.saml_response = saml_response
