from __future__ import annotations

# Curated IEEE OUI prefixes (XX:XX:XX) for common enterprise, lab, and consumer vendors.
OUI_VENDORS: dict[str, str] = {
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "00:05:69": "VMware",
    "08:00:27": "Oracle VirtualBox",
    "52:54:00": "QEMU / KVM",
    "00:15:5D": "Microsoft Hyper-V",
    "02:42:AC": "Docker Container",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "00:1A:11": "Google",
    "3C:5A:B4": "Google",
    "F4:F5:D8": "Google",
    "00:1B:63": "Apple",
    "00:23:12": "Apple",
    "3C:15:C2": "Apple",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    "28:CF:E9": "Apple",
    "00:16:32": "Samsung",
    "24:4B:81": "Samsung",
    "5C:3C:27": "Samsung",
    "8C:F5:A3": "Samsung",
    "CC:07:AB": "Samsung",
    "64:B4:73": "Xiaomi",
    "7C:1D:D9": "Xiaomi",
    "F8:A4:5F": "Xiaomi",
    "00:E0:FC": "Huawei",
    "48:46:FB": "Huawei",
    "88:E3:AB": "Huawei",
    "00:1E:67": "Intel",
    "3C:97:0E": "Intel",
    "68:05:CA": "Intel",
    "A0:36:9F": "Intel",
    "D8:9E:F3": "Dell",
    "F0:1F:AF": "Dell",
    "00:14:22": "Dell",
    "3C:D9:2B": "HP / HPE",
    "94:57:A5": "HP / HPE",
    "54:EE:75": "Lenovo",
    "98:FA:9B": "Lenovo",
    "00:0C:43": "TP-Link",
    "50:C7:BF": "TP-Link",
    "C0:25:E9": "TP-Link",
    "E8:94:F6": "TP-Link",
    "00:1B:D5": "Cisco",
    "00:26:0B": "Cisco",
    "64:A0:E7": "Cisco",
    "CC:46:D6": "Cisco",
    "4C:5E:0C": "MikroTik",
    "64:D1:54": "MikroTik",
    "D4:CA:6D": "MikroTik",
    "24:A4:3C": "Ubiquiti",
    "78:8A:20": "Ubiquiti",
    "F0:9F:C2": "Ubiquiti",
    "00:09:0F": "Fortinet",
    "90:6C:AC": "Fortinet",
    "00:14:6C": "Netgear",
    "C0:3F:0E": "Netgear",
    "00:1B:11": "D-Link",
    "00:E0:4C": "Realtek",
}


def lookup_mac_vendor(mac_address: str | None) -> str | None:
    """Return manufacturer name from MAC OUI prefix, or None if unavailable/unknown."""
    if not mac_address:
        return None
    normalized = mac_address.strip().upper().replace("-", ":")
    parts = normalized.split(":")
    if len(parts) < 3:
        return None
    prefix = ":".join(parts[:3])
    return OUI_VENDORS.get(prefix)
