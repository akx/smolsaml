import pytest

from smolsaml.models.idp_configuration import IDPConfiguration
from tests.conftest import metadata_fixtures


@pytest.mark.parametrize("idp_config_path", metadata_fixtures)
def test_idp_config(idp_config_path):
    assert IDPConfiguration.from_metadata_xml(idp_config_path.read_text())


def test_replace_signing_key_descriptors(keycloak_idp_configuration):
    keycloak_idp_configuration.replace_signing_key_descriptors(["AQID", "BAUG"])
    assert list(keycloak_idp_configuration.get_signing_certificates()) == [
        b"\x01\x02\x03",
        b"\x04\x05\x06",
    ]
