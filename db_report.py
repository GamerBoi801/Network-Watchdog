#!/usr/bin/env python3
"""
db_report.py — summarise the alerts Network Watchdog has already recorded.

Run this ON THE PI (where watchdog.db lives), after you've done your testing:

    python3 db_report.py                 # reads ./watchdog.db
    python3 db_report.py /path/to/watchdog.db

It prints real evidence from your own test session: how many devices were
seen, how many alerts of each type fired, the severity split, the time span,
and a few example alerts. This proves every detector works on real attacks —
good material for the Evaluation section and the demo write-up.

Note: the database records detections, not the attacks you launched, so it
cannot by itself give a "detection rate %" or latency. For those, use the
quick manual trial method (see the chat), or the evaluate.py harness.
"""

import sqlite3
import sys
import time
from collections import Counter

db_path = sys.argv[1] if len(sys.argv) > 1 else "watchdog.db"

try:
    conn = sqlite3.connect(db_path)
except Exception as e:
    print(f"Could not open {db_path}: {e}")
    sys.exit(1)
conn.row_factory = sqlite3.Row

alerts = conn.execute("SELECT * FROM alerts ORDER BY ts").fetchall()
devices = conn.execute("SELECT * FROM devices ORDER BY last_seen").fetchall()

KIND_LABEL = {
    "arp_spoof": "ARP spoof",
    "port_scan": "Port scan",
    "new_device": "New device",
    "deauth": "Deauth flood",
}

print("=" * 56)
print("NETWORK WATCHDOG — CAPTURED DATA SUMMARY")
print("=" * 56)
print(f"Database        : {db_path}")
print(f"Devices seen    : {len(devices)}")
print(f"Total alerts    : {len(alerts)}")

if alerts:
    span = alerts[-1]["ts"] - alerts[0]["ts"]
    print(f"First alert     : {time.ctime(alerts[0]['ts'])}")
    print(f"Last alert      : {time.ctime(alerts[-1]['ts'])}")
    print(f"Monitoring span : {span/60:.1f} minutes")

print("\nAlerts by type:")
by_kind = Counter(a["kind"] for a in alerts)
for kind in ("arp_spoof", "port_scan", "new_device", "deauth"):
    n = by_kind.get(kind, 0)
    mark = "detected" if n else "none recorded"
    print(f"  {KIND_LABEL.get(kind, kind):<13} {n:>4}   ({mark})")

print("\nAlerts by severity:")
by_sev = Counter(a["severity"] for a in alerts)
for sev in ("critical", "warning", "info"):
    print(f"  {sev:<9} {by_sev.get(sev, 0):>4}")

print("\nSample alerts (most recent first):")
for a in list(reversed(alerts))[:8]:
    stamp = time.strftime("%H:%M:%S", time.localtime(a["ts"]))
    print(f"  [{stamp}] [{a['severity']:8}] {KIND_LABEL.get(a['kind'], a['kind'])}"
          f": {a['message']}")

print("\nDevices (most recent first):")
for d in list(reversed(devices))[:10]:
    print(f"  {str(d['ip'] or '?'):<15} {d['mac']:<20} {d['vendor'] or '-'}")

print("=" * 56)