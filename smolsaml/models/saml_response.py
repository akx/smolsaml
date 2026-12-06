from __future__ import annotations

import dataclasses
import datetime
import warnings
from typing import Any

from smolsaml.consts import SAML_NAMEID_FORMAT_ENTITY
from smolsaml.models.saml_assertion import SAMLAssertion
from smolsaml.models.saml_name_id import SAMLNameID
from smolsaml.models.saml_status import SAMLStatus
from smolsaml.utils.saml import from_saml_timestamp
from smolsaml.utils.xml import parse_to_dict


@dataclasses.dataclass
class SAMLResponse:
    destination: str
    id: str
    in_response_to: str | None
    consent: str | None
    issue_instant: datetime.datetime
    assertion: SAMLAssertion | None
    issuer: SAMLNameID
    status: SAMLStatus
    raw_signature: Any

    @classmethod
    def from_xml(cls, xml: str | bytes) -> SAMLResponse:
        """
        Parse a SAML response from XML.

        !!! WARNING !!!
        This does NOT verify the signature of the response, nor validate it
        in any other way (issuer, destination, request ID, ...).
        The result is entirely untrusted, attacker-controllable data.

        To process a SAML response received from an IdP,
        use `smolsaml.login.process_saml_response` instead.
        """
        data = parse_to_dict(xml)
        response = data.pop("samlp:Response")
        assert not data  # no other elements
        assert response.pop("@Version") == "2.0"
        destination = response.pop("@Destination")
        id = response.pop("@ID")
        in_response_to = response.pop("@InResponseTo", None)
        issue_instant = from_saml_timestamp(response.pop("@IssueInstant"))
        issuer = SAMLNameID.from_xml_value(response.pop("saml:Issuer"))
        status = SAMLStatus.from_xml_value(response.pop("samlp:Status"))
        assertion_data = response.pop("saml:Assertion", None)
        if assertion_data:
            assertion = SAMLAssertion.from_xml_dict(assertion_data)
        else:
            assertion = None
        signature = response.pop("ds:Signature", None)
        response.pop("@xmlns", None)
        consent = response.pop("@Consent", None)
        if response:
            warnings.warn(f"Unparsed response elements: {response}")
        return cls(
            destination=destination,
            id=id,
            in_response_to=in_response_to,
            issue_instant=issue_instant,
            assertion=assertion,
            issuer=issuer,
            status=status,
            raw_signature=signature,
            consent=consent,
        )

    def check_issuer(self, issuer: str) -> bool:
        if (
            isinstance(self.issuer, dict)
            and self.issuer.get("@Format") == SAML_NAMEID_FORMAT_ENTITY
        ):
            issuer_str = self.issuer["#text"]
        else:
            issuer_str = self.issuer
        return issuer_str == issuer
