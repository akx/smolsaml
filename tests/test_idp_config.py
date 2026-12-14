import pytest

from smolsaml.models.idp_configuration import IDPConfiguration
from tests.conftest import fixtures_path, metadata_fixtures


@pytest.mark.parametrize("idp_config_path", metadata_fixtures)
def test_idp_config(idp_config_path):
    assert IDPConfiguration.from_metadata_xml(idp_config_path.read_text())


def test_replace_signing_key_descriptors(keycloak_idp_configuration):
    keycloak_idp_configuration.replace_signing_key_descriptors(["AQID", "BAUG"])
    assert list(keycloak_idp_configuration.get_signing_certificates()) == [
        b"\x01\x02\x03",
        b"\x04\x05\x06",
    ]


def test_key_descriptor_without_use():
    # A KeyDescriptor without `use` is for both signing and encryption.
    metadata_xml = (fixtures_path / "keycloak-idp-metadata.xml").read_text()
    assert ' use="signing"' in metadata_xml
    idp_configuration = IDPConfiguration.from_metadata_xml(
        metadata_xml.replace(' use="signing"', "")
    )
    assert len(list(idp_configuration.get_signing_certificates())) == 1
    idp_configuration.replace_signing_key_descriptors(["AQID"])
    assert list(idp_configuration.get_signing_certificates()) == [b"\x01\x02\x03"]
    # The old key is retained, but only for encryption.
    assert [kd["@use"] for kd in idp_configuration.key_descriptors] == [
        "encryption",
        "signing",
    ]
