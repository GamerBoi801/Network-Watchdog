"""
sniffer.py — the threaded engine that drives all detectors.

Scapy's sniff() blocks forever, so each capture runs in its own thread. We run
two capture loops:

  * the NORMAL interface (e.g. wlan0 / eth0): feeds the ARP, device-discovery
    and port-scan detectors.
  * the MONITOR interface (e.g. wlan1mon), if given: feeds the deauth detector.

Every detector writes to the shared `storage` module, which is thread-safe.

Run this directly for a headless capture (prints a heartbeat), or import
`start_sniffers()` from run.py to launch it alongside the API.

Requires root (raw sockets). See README for the sudo / setcap options.
"""

import argparse
import threading
import time

from scapy.all import sniff

import storage
from oui import lookup as oui_lookup
from detectors.arp_spoof import ArpSpoofDetector
from detectors.device_discovery import DeviceDiscoveryDetector
from detectors.port_scan import PortScanDetector
from detectors.deauth import DeauthDetector


def _dispatch(detectors):
    """Return a prn callback that offers each packet to every detector."""
    def handle(pkt):
        for det in detectors:
            try:
                det.inspect(pkt)
            except Exception as exc:  # one bad packet must not kill the thread
                print(f"[warn] {det.__class__.__name__}: {exc}")
    return handle


def _run_loop(iface, detectors, bpf_filter):
    print(f"[sniffer] listening on {iface} "
          f"({'filter=' + bpf_filter if bpf_filter else 'no filter'})")
    sniff(iface=iface, filter=bpf_filter, prn=_dispatch(detectors),
          store=False)


def start_sniffers(normal_iface, monitor_iface=None, gateway_ip=None):
    """Launch capture threads. Returns the list of threads (daemon)."""
    storage.init_db()
    threads = []

    normal_detectors = [
        ArpSpoofDetector(storage, gateway_ip=gateway_ip),
        DeviceDiscoveryDetector(storage, oui_lookup=oui_lookup),
        PortScanDetector(storage),
    ]
    # Combine the BPF filters the normal detectors want into one capture.
    # ARP + device-discovery want "arp"; port-scan wants "tcp or udp".
    normal_filter = "arp or tcp or udp"
    t = threading.Thread(
        target=_run_loop, args=(normal_iface, normal_detectors, normal_filter),
        daemon=True,
    )
    t.start()
    threads.append(t)

    if monitor_iface:
        deauth_detectors = [DeauthDetector(storage)]
        t2 = threading.Thread(
            target=_run_loop, args=(monitor_iface, deauth_detectors, None),
            daemon=True,
        )
        t2.start()
        threads.append(t2)
    else:
        print("[sniffer] no monitor interface given; deauth detection disabled")

    return threads


def main():
    ap = argparse.ArgumentParser(description="Network Watchdog sniffer engine")
    ap.add_argument("--iface", required=True,
                    help="normal interface to sniff, e.g. wlan0 or eth0")
    ap.add_argument("--monitor", default=None,
                    help="monitor-mode interface for deauth, e.g. wlan1mon")
    ap.add_argument("--gateway", default=None,
                    help="gateway IP, so spoofing it is treated as critical")
    args = ap.parse_args()

    start_sniffers(args.iface, args.monitor, args.gateway)

    # Heartbeat so a headless run shows it is alive.
    try:
        while True:
            time.sleep(15)
            s = storage.get_stats()
            print(f"[heartbeat] devices={s['devices']} alerts={s['alerts']} "
                  f"by_kind={s['by_kind']}")
    except KeyboardInterrupt:
        print("\n[sniffer] stopping")


if __name__ == "__main__":
    main()
