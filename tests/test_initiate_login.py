import datetime
from xml.etree import ElementTree

import pytest

from smolsaml.login import initiate_login
from smolsaml.models.idp_configuration import IDPConfiguration
from smolsaml.models.sp_configuration import SPConfiguration
from smolsaml.utils.saml import from_saml_timestamp, saml_unserialize, to_saml_timestamp


def test_initiate_login(
    example_sp_configuration: SPConfiguration,
    keycloak_idp_configuration: IDPConfiguration,
):
    redir = initiate_login(
        idp_configuration=keycloak_idp_configuration,
        sp_configuration=example_sp_configuration,
        request_id="123",
        relay_state="456",
    )
    # We know this magic from the test fixtures
    assert redir.full_url.startswith(
        "http://127.0.0.1:8080/auth/realms/master/protocol/saml?arg=1"
    )
    assert redir.full_url.count("?") == 1
    assert redir.full_url.count("&") >= 1
    assert "RelayState=456" in redir.full_url
    assert "SAMLRequest=" in redir.full_url


@pytest.mark.usefixtures("non_utc_local_timezone")
def test_issue_instant_is_utc(
    example_sp_configuration: SPConfiguration,
    keycloak_idp_configuration: IDPConfiguration,
):
    redir = initiate_login(
        idp_configuration=keycloak_idp_configuration,
        sp_configuration=example_sp_configuration,
        request_id="123",
    )
    request = ElementTree.fromstring(saml_unserialize(redir.parameters["SAMLRequest"]))
    issue_instant = from_saml_timestamp(request.attrib["IssueInstant"])
    utc_now = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
    assert abs(utc_now - issue_instant) < datetime.timedelta(minutes=1)


@pytest.mark.usefixtures("non_utc_local_timezone")
def test_to_saml_timestamp():
    naive = datetime.datetime(2026, 12, 14, 14, 4, 54, 123456)
    assert to_saml_timestamp(naive) == "2026-12-14T14:04:54Z"  # assumed to be UTC
    helsinki = datetime.timezone(datetime.timedelta(hours=2))
    aware = datetime.datetime(2026, 12, 14, 16, 4, 54, tzinfo=helsinki)
    assert to_saml_timestamp(aware) == "2026-12-14T14:04:54Z"
