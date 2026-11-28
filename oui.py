"""
Tiny vendor lookup from a MAC's first three bytes (the OUI).

A full IEEE OUI database has tens of thousands of entries. For a class project
a small built-in table covers the common devices you'll actually see, and the
code falls back to None (unknown) otherwise. If you drop the official
`oui.txt` next to this file, it will be parsed and used instead.

Lookup is intentionally dependency-free so it runs anywhere on the Pi.
"""

from pathlib import Path

# A handful of common prefixes (uppercase, no separators). Extend freely.
_BUILTIN = {
    "DCA632": "Raspberry Pi",
    "E45F01": "Raspberry Pi",
    "B827EB": "Raspberry Pi",
    "D83ADD": "Raspberry Pi",
    "001A11": "Google",
    "3C5AB4": "Google",
    "F4F5E8": "Google",
    "001A2B": "Ayecom",
    "F09FC2": "Ubiquiti",
    "245A4C": "Ubiquiti",
    "FCECDA": "Ubiquiti",
    "A4C138": "Telink",
    "001D0F": "TP-Link",
    "50C7BF": "TP-Link",
    "C46E1F": "TP-Link",
    "AC84C6": "TP-Link",
    "D8150D": "TP-Link",
    "001882": "Huawei",
    "48DB50": "Huawei",
    "FCE998": "Apple",
    "F0DBF8": "Apple",
    "A4B197": "Apple",
    "DCA904": "Apple",
    "001377": "Samsung",
    "5CF6DC": "Samsung",
    "E8508B": "Samsung",
    "0024D7": "Intel",
    "3C9509": "Intel",
    "A0A8CD": "Intel",
    "001B21": "Intel",
}

_table = dict(_BUILTIN)

# Optionally enrich from an official oui.txt if present (IEEE "oui.txt" format).
_oui_file = Path(__file__).with_name("oui.txt")
if _oui_file.exists():
    try:
        for line in _oui_file.read_text(errors="ignore").splitlines():
            if "(hex)" in line:
                left, vendor = line.split("(hex)")
                prefix = left.strip().replace("-", "").upper()
                if len(prefix) == 6:
                    _table.setdefault(prefix, vendor.strip())
    except Exception:
        pass


def lookup(mac):
    """Return a vendor string for a MAC address, or None if unknown."""
    if not mac:
        return None
    prefix = mac.replace(":", "").replace("-", "").upper()[:6]
    return _table.get(prefix)
