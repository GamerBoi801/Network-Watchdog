#!/usr/bin/env python3
"""
evaluate.py — GA-4 evaluation harness for Network Watchdog.

Runs each attack N times against the Pi and measures, per trial:
  * whether the alert appeared     -> detection rate (%)
  * seconds from attack to alert   -> alert latency
Then idles with no attack to count false positives.

Run on the ATTACKER LAPTOP (same machine that launches attacks), as root:

    sudo python3 evaluate.py --pi 10.1.170.27 --iface wlx98ba5fdee6da --gateway 10.1.170.1

Robust to the Pi being briefly busy during a scan (it retries instead of
crashing), and uses a light scan so the Pi's web server stays responsive.
"""

import argparse
import json
import statistics
import subprocess
import time
import urllib.request
import urllib.error


def api_alerts(base, since_id=0, retries=4):
    """Fetch alerts newer than since_id. Retries a few times if the Pi is
    momentarily busy (e.g. mid-scan); returns [] if it still can't."""
    url = f"{base}/api/alerts?since_id={since_id}"
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                return json.load(r)
        except Exception:
            time.sleep(0.3)
    return []


def latest_id(base):
    alerts = api_alerts(base, 0)
    return alerts[0]["id"] if alerts else 0


def reachable(base):
    try:
        urllib.request.urlopen(f"{base}/api/stats", timeout=5).read()
        return True
    except Exception:
        return False


def run_trial(base, kind, launch, timeout=25):
    """Launch one attack, measure seconds until its alert appears.

    `launch` is a callable that starts the attack; it may return a Popen
    (which we stop afterwards) or None. Returns latency, or None if missed.
    Never crashes on a transient network error — it just keeps polling.
    """
    baseline = latest_id(base)
    t0 = time.time()
    proc = launch()
    latency = None
    try:
        while time.time() - t0 < timeout:
            for al in api_alerts(base, baseline):
                if al["kind"] == kind:
                    latency = time.time() - t0
                    break
            if latency is not None:
                break
            time.sleep(0.3)
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
    return latency


def evaluate_attack(base, name, kind, launch, trials, cooldown):
    print(f"\n=== {name}: {trials} trials ===")
    latencies = []
    detected = 0
    for i in range(1, trials + 1):
        lat = run_trial(base, kind, launch)
        if lat is not None:
            detected += 1
            latencies.append(lat)
            print(f"  trial {i}: DETECTED in {lat:.2f}s")
        else:
            print(f"  trial {i}: MISSED")
        if i < trials:
            time.sleep(cooldown)
    rate = 100.0 * detected / trials
    avg_lat = statistics.mean(latencies) if latencies else float("nan")
    return {"name": name, "trials": trials, "detected": detected,
            "rate": rate, "avg_latency": avg_lat}


def measure_false_positives(base, seconds):
    print(f"\n=== False positives: idling {seconds}s with NO attack ===")
    baseline = latest_id(base)
    time.sleep(seconds)
    fp = [a for a in api_alerts(base, baseline)
          if a["kind"] in {"arp_spoof", "port_scan", "deauth"}]
    print(f"  {len(fp)} attack-type alert(s) during idle")
    for a in fp:
        print(f"    - {a['kind']}: {a['message']}")
    return len(fp)


def main():
    ap = argparse.ArgumentParser(description="Network Watchdog GA-4 evaluation")
    ap.add_argument("--pi", required=True, help="Pi IP address")
    ap.add_argument("--iface", required=True, help="your laptop's interface")
    ap.add_argument("--gateway", required=True, help="gateway IP")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--fp-seconds", type=int, default=120)
    ap.add_argument("--no-fp", action="store_true")
    args = ap.parse_args()

    base = f"http://{args.pi}:{args.port}"
    print(f"Target Pi API: {base}")
    if not reachable(base):
        print(f"ERROR: cannot reach {base}. Is Watchdog running and are you "
              f"on the same network?")
        return

    # Light SYN scan: 100 ports is well over the 20-port threshold, finishes
    # fast, and keeps the Pi's web server responsive during the trial.
    def nmap_launch():
        return subprocess.Popen(
            ["nmap", "-sS", "-T4", "-p", "1-100", args.pi],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # ARP spoof with a FRESH RANDOM MAC each trial, so every spoof is a real
    # change the detector must catch (not a repeat of a MAC it already learned).
    def arp_launch():
        import random
        from scapy.all import Ether, ARP, sendp
        fake = "02:%02x:%02x:%02x:%02x:%02x" % tuple(
            random.randint(0, 255) for _ in range(5))
        pkt = (Ether(dst="ff:ff:ff:ff:ff:ff") /
               ARP(op=2, psrc=args.gateway, hwsrc=fake,
                   pdst=args.gateway, hwdst="ff:ff:ff:ff:ff:ff"))
        sendp(pkt, iface=args.iface, count=4, inter=0.3, verbose=0)
        return None

    results = []
    results.append(evaluate_attack(base, "Port scan", "port_scan",
                                   nmap_launch, trials=args.trials, cooldown=15))
    results.append(evaluate_attack(base, "ARP spoof", "arp_spoof",
                                   arp_launch, trials=args.trials, cooldown=6))

    fp = None if args.no_fp else measure_false_positives(base, args.fp_seconds)

    print("\n" + "=" * 64)
    print("GA-4 EVALUATION RESULTS")
    print("=" * 64)
    print(f"{'Attack':<14}{'Trials':>7}{'Detected':>10}{'Rate':>8}{'Avg latency':>14}")
    for r in results:
        lat = "   n/a" if r["avg_latency"] != r["avg_latency"] else f"{r['avg_latency']:.2f}s"
        print(f"{r['name']:<14}{r['trials']:>7}{r['detected']:>10}"
              f"{r['rate']:>7.0f}%{lat:>14}")

    all_detected = sum(r["detected"] for r in results)
    all_trials = sum(r["trials"] for r in results)
    lats = [r["avg_latency"] for r in results
            if r["avg_latency"] == r["avg_latency"]]  # drop NaN
    overall_rate = 100.0 * all_detected / all_trials if all_trials else 0
    overall_lat = statistics.mean(lats) if lats else float("nan")

    print("\n--- NUMBERS FOR THE SLIDE ---")
    print(f"  Detection rate : {overall_rate:.0f}%")
    if overall_lat == overall_lat:
        print(f"  Alert latency  : {overall_lat:.1f}s")
    else:
        print(f"  Alert latency  : n/a")
    if fp is not None:
        print(f"  False positives: {fp}  (in {args.fp_seconds}s idle)")
    print("-" * 30)


if __name__ == "__main__":
    main()
