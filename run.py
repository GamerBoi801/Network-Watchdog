"""
run.py — start everything with one command.

Launches the sniffer threads (capture + detection) and then serves the API +
dashboard with uvicorn, all in one process. This is the normal way to run the
whole system on the Pi.

    sudo /home/geese/watchdog-env/bin/python3 run.py \
        --iface wlan0 --monitor wlan1mon --gateway 192.168.1.1

The --monitor and --gateway flags are optional:
  * without --monitor, deauth detection is simply off.
  * --gateway lets the ARP detector treat spoofing the router as critical.

Open the dashboard at  http://<pi-ip>:8000  from your laptop.
"""

import argparse

import uvicorn

import sniffer


def main():
    ap = argparse.ArgumentParser(description="Network Watchdog — all-in-one")
    ap.add_argument("--iface", required=True, help="normal interface, e.g. wlan0")
    ap.add_argument("--monitor", default=None, help="monitor iface, e.g. wlan1mon")
    ap.add_argument("--gateway", default=None, help="gateway IP (optional)")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args()

    # Start capture/detection in background threads.
    sniffer.start_sniffers(args.iface, args.monitor, args.gateway)

    # Serve the API + dashboard in the foreground.
    print(f"[run] dashboard → http://<pi-ip>:{args.port}")
    uvicorn.run("api:app", host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
