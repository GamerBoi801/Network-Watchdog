"""
Port scan detector.

A port scan is reconnaissance: one source touches many ports on a target in a
short time to find which services are open. The signature is therefore not any
single packet but a *rate* — many distinct destination ports from one source
IP within a window.

We keep, per source IP, the set of destination ports seen in the last
WINDOW seconds. When that set grows past THRESHOLD, we raise one alert and then
go quiet for that source for COOLDOWN seconds, so a single nmap run produces one
alert rather than hundreds.

Note on visibility: we naturally see scans aimed at the Pi itself, and any
broadcast traffic. To see scans aimed at *other* hosts, the Pi must sit in the
traffic path (the access-point stretch goal).
"""

import time
from collections import defaultdict

from scapy.all import IP, TCP, UDP

WINDOW = 5          # seconds to remember ports for
THRESHOLD = 20      # distinct ports from one source within the window => scan
COOLDOWN = 30       # seconds of silence per source after an alert


class PortScanDetector:
    sniff_filter = "tcp or udp"
    iface_kind = "normal"

    def __init__(self, storage):
        self.storage = storage
        # source_ip -> list of (timestamp, port)
        self.hits = defaultdict(list)
        self.last_alert = {}   # source_ip -> timestamp of last alert

    def inspect(self, pkt):
        if not pkt.haslayer(IP):
            return
        if pkt.haslayer(TCP):
            dport = pkt[TCP].dport
        elif pkt.haslayer(UDP):
            dport = pkt[UDP].dport
        else:
            return

        src = pkt[IP].src
        now = time.time()

        # Drop entries older than the window.
        recent = [(t, p) for (t, p) in self.hits[src] if now - t <= WINDOW]
        recent.append((now, dport))
        self.hits[src] = recent

        distinct_ports = {p for (_, p) in recent}
        if len(distinct_ports) < THRESHOLD:
            return

        # Respect cooldown so one scan is one alert.
        if now - self.last_alert.get(src, 0) < COOLDOWN:
            return

        self.last_alert[src] = now
        self.storage.add_alert(
            "port_scan",
            f"Port scan from {src}: {len(distinct_ports)} ports in {WINDOW}s",
            severity="warning",
            source=src,
        )
