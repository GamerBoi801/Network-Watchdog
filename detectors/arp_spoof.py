"""
ARP spoof detector.

Principle: a healthy network keeps one hardware address (MAC) per network
address (IP). An attacker who wants to sit in the middle broadcasts fake ARP
replies claiming someone else's IP — usually the gateway's — belongs to the
attacker's MAC. Because ARP has no authentication, victims believe it.

We cannot be fooled because we never *obey* ARP replies; we only *watch* them
and remember the mapping we learned first. When an IP's MAC changes, that
contradiction is the signature of a spoof.

Tuning notes (why this is more than 5 lines):
  - A mapping can change legitimately (a device replaced, a new DHCP lease to a
    different host). So a single change is only a warning.
  - An attacker re-announces the lie many times per second to keep the victim
    poisoned. We count how many conflicting replies arrive in a short window;
    a sustained burst is escalated to CRITICAL. A one-off change is INFO/warning.
  - The gateway is the attacker's favourite target, so a change there is treated
    more seriously than a change for an ordinary host.
"""

import time
from collections import deque

from scapy.all import ARP

# How long (seconds) a run of conflicting replies counts toward "sustained".
BURST_WINDOW = 10
# Conflicting replies within the window to call it a real, active attack.
BURST_THRESHOLD = 5


class ArpSpoofDetector:
    sniff_filter = "arp"        # BPF filter so Scapy only hands us ARP packets
    iface_kind = "normal"       # runs on the normal (managed) interface

    def __init__(self, storage, gateway_ip=None):
        self.storage = storage
        self.gateway_ip = gateway_ip
        self.ip_to_mac = {}                 # the honest table we build up
        self.recent_conflicts = deque()     # timestamps of recent conflicts

    def inspect(self, pkt):
        if not pkt.haslayer(ARP):
            return
        arp = pkt[ARP]
        # op == 2 is an ARP reply ("is-at"). Replies are what carry the claim.
        if arp.op != 2:
            return

        ip = arp.psrc
        mac = arp.hwsrc.lower()
        if not ip or not mac:
            return

        known = self.ip_to_mac.get(ip)
        if known is None:
            # First time we learn this IP. Record it as the baseline truth.
            self.ip_to_mac[ip] = mac
            return

        if known == mac:
            return  # consistent, nothing to see

        # --- conflict: this IP now claims a different MAC ---
        now = time.time()
        self.recent_conflicts.append(now)
        while self.recent_conflicts and now - self.recent_conflicts[0] > BURST_WINDOW:
            self.recent_conflicts.popleft()

        is_gateway = (ip == self.gateway_ip)
        sustained = len(self.recent_conflicts) >= BURST_THRESHOLD

        if sustained or is_gateway:
            severity = "critical"
        else:
            severity = "warning"

        target = "gateway " if is_gateway else ""
        msg = (
            f"ARP spoof: {target}{ip} was {known}, now claimed by {mac}"
            + (f" ({len(self.recent_conflicts)} conflicts/{BURST_WINDOW}s)"
               if sustained else "")
        )
        self.storage.add_alert("arp_spoof", msg, severity=severity, source=ip)

        # Adopt the newest mapping so we alert again only on the *next* change,
        # not on every single poisoned reply.
        self.ip_to_mac[ip] = mac
