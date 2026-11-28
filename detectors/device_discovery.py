"""
Device discovery.

Every device announces itself through broadcast ARP (and DHCP). We learn each
hardware address (MAC) the first time we see it and raise an INFO alert for a
device we've never seen before. The vendor is read from the first three bytes
of the MAC (the Organisationally Unique Identifier, or OUI) via an optional
lookup table, so an alert can say "new TP-Link device" rather than just a
number.

This detector is intentionally gentle: a new device is information, not an
attack. But an unexpected new device on a small network is exactly the kind of
thing the owner wants to know about.
"""

from scapy.all import ARP


class DeviceDiscoveryDetector:
    sniff_filter = "arp"
    iface_kind = "normal"

    def __init__(self, storage, oui_lookup=None):
        self.storage = storage
        # oui_lookup: callable(mac) -> vendor string or None
        self.oui_lookup = oui_lookup or (lambda mac: None)

    def inspect(self, pkt):
        if not pkt.haslayer(ARP):
            return
        arp = pkt[ARP]
        mac = (arp.hwsrc or "").lower()
        ip = arp.psrc or None
        if not mac:
            return

        vendor = self.oui_lookup(mac)
        is_new = self.storage.upsert_device(mac, ip=ip, vendor=vendor)
        if is_new:
            label = f"{ip or 'unknown IP'}"
            if vendor:
                label += f" ({vendor})"
            self.storage.add_alert(
                "new_device",
                f"New device joined the network: {label} [{mac}]",
                severity="info",
                source=ip or mac,
            )
