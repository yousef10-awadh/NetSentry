import pytest
from pydantic import ValidationError

from app.schemas.asset import AssetCreate
from app.schemas.network import NetworkCreate


def test_network_cidr_is_normalized():
    network = NetworkCreate(
        name=" Office Network ",
        cidr="192.168.50.0/24",
    )

    assert network.name == "Office Network"
    assert network.cidr == "192.168.50.0/24"


def test_network_rejects_non_network_address():
    with pytest.raises(ValidationError):
        NetworkCreate(
            name="Invalid Network",
            cidr="192.168.50.10/24",
        )


def test_network_rejects_invalid_cidr():
    with pytest.raises(ValidationError):
        NetworkCreate(
            name="Invalid Network",
            cidr="not-a-cidr",
        )


def test_asset_ip_is_normalized():
    asset = AssetCreate(
        ip_address="192.168.50.10",
        mac_address="aa-bb-cc-dd-ee-ff",
    )

    assert asset.ip_address == "192.168.50.10"
    assert asset.mac_address == "AA:BB:CC:DD:EE:FF"
    assert asset.status == "unknown"


def test_asset_rejects_invalid_ip():
    with pytest.raises(ValidationError):
        AssetCreate(ip_address="999.999.999.999")


def test_asset_rejects_invalid_mac():
    with pytest.raises(ValidationError):
        AssetCreate(
            ip_address="192.168.50.10",
            mac_address="INVALID-MAC",
        )
