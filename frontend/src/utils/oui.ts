const OUI_VENDORS: Record<string, string> = {
  "00:0C:29": "VMware",
  "00:50:56": "VMware",
  "00:05:69": "VMware",
  "08:00:27": "Oracle VirtualBox",
  "52:54:00": "QEMU / KVM",
  "00:15:5D": "Microsoft Hyper-V",
  "02:42:AC": "Docker",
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
};

export function lookupMacVendor(mac?: string | null): string | null {
  if (!mac) return null;
  const parts = mac.trim().toUpperCase().replace(/-/g, ":").split(":");
  if (parts.length < 3) return null;
  return OUI_VENDORS[parts.slice(0, 3).join(":")] || null;
}

export interface DeviceProfile {
  deviceType: string;
  osHint: string;
}

export function inferDeviceProfile(
  ports?: { port: number; state: string; service_name?: string | null }[],
  vendor?: string | null
): DeviceProfile {
  const open = (ports || []).filter((p) => p.state.toLowerCase() === "open");
  const blob = open.map((p) => (p.service_name || "").toLowerCase()).join(" | ");
  const portNums = new Set(open.map((p) => p.port));
  const v = (vendor || "").toLowerCase();

  if (blob.includes("mikrotik") || v.includes("mikrotik")) {
    return { deviceType: "Router / Gateway", osHint: "MikroTik RouterOS" };
  }
  if (blob.includes("cisco") || v.includes("cisco") || v.includes("ubiquiti") || v.includes("tp-link") || v.includes("fortinet")) {
    return { deviceType: "Network Device", osHint: vendor || "Network OS" };
  }
  if (blob.includes("kerberos") || (portNums.has(88) && (portNums.has(135) || portNums.has(445)))) {
    return { deviceType: "Domain Controller", osHint: "Windows Server (AD)" };
  }
  if (blob.includes("microsoft windows") || blob.includes("microsoft-ds") || portNums.has(3389) || (portNums.has(135) && portNums.has(445))) {
    return { deviceType: "Windows Host", osHint: "Microsoft Windows" };
  }
  if (blob.includes("ubuntu")) {
    return { deviceType: "Linux Server", osHint: "Ubuntu Linux" };
  }
  if (blob.includes("debian")) {
    return { deviceType: "Linux Host", osHint: "Debian Linux" };
  }
  if (blob.includes("linux") || blob.includes("openssh") || blob.includes("postfix") || blob.includes("vsftpd")) {
    return { deviceType: "Linux / Unix Host", osHint: "Linux" };
  }
  if (v.includes("apple")) {
    return { deviceType: "Apple Device", osHint: "macOS / iOS" };
  }
  if (v.includes("vmware") || v.includes("virtualbox") || v.includes("qemu")) {
    return { deviceType: "Virtual Machine", osHint: vendor || "Hypervisor Guest" };
  }
  return { deviceType: "Network Host", osHint: "Unknown OS" };
}
