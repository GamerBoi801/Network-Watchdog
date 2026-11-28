"""
Deauthentication flood detector.

A Wi-Fi deauthentication frame is a management frame that tells a client it has
been disconnected. It is unauthenticated, so an attacker can forge a flood of
them to knock devices off a network — a denial-of-service that is invisible to
the eye. The attack is in the air, so we can only see it with an adapter in
monitor mode, which hands us raw 802.11 frames regardless of destination.

Signature: a burst of deauth frames in a short window. A handful is normal
network housekeeping; a flood is an attack.

This detector only produces results when the sniffer feeds it from a
monitor-mode interface. On a normal interface it simply never matches.
"""

import time
from collections import deque

try:
    from scapy.all import Dot11Deauth
except Exception:  # Dot11 layers may be unavailable on some builds
    Dot11Deauth = None

WINDOW = 5          # seconds
THRESHOLD = 20      # deauth frames within the window => flood
COOLDOWN = 20       # seconds of silence after an alert


class DeauthDetector:
    sniff_filter = None          # 802.11 management frames; no BPF filter
    iface_kind = "monitor"       # requires the monitor-mode adapter

    def __init__(self, storage):
        self.storage = storage
        self.events = deque()
        self.last_alert = 0

    def inspect(self, pkt):
        if Dot11Deauth is None or not pkt.haslayer(Dot11Deauth):
            return
        now = time.time()
        self.events.append(now)
        while self.events and now - self.events[0] > WINDOW:
            self.events.popleft()

        if len(self.events) < THRESHOLD:
            return
        if now - self.last_alert < COOLDOWN:
            return

        self.last_alert = now
        self.storage.add_alert(
            "deauth",
            f"Deauth flood: {len(self.events)} frames in {WINDOW}s "
            f"(clients being forced offline)",
            severity="critical",
            source="wireless",
        )
