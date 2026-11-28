# Network Watchdog

A Raspberry Pi that passively watches a local network and raises **real-time
alerts** for the common local-network attacks, shown live on a web dashboard.
Detection and alerting only — it does not block traffic.

Built for CS202 (GIKI, Fall 2026).

## What it detects

| Module | Attack | How |
| --- | --- | --- |
| `device_discovery` | A new/unknown host joins | First-seen MAC via broadcast ARP; vendor from the OUI |
| `arp_spoof` | Someone impersonating the gateway (MITM) | An IP's MAC changes; sustained/gateway changes → critical |
| `port_scan` | Reconnaissance | One source hits many ports in a short window |
| `deauth` | Wi-Fi clients forced offline (DoS) | Burst of 802.11 deauth frames (needs monitor mode) |

## Architecture

```
network traffic
  → capture (Scapy, 2 interfaces)   sniffer.py
  → detectors (one per attack)      detectors/
  → SQLite (devices + alerts)       storage.py
  → FastAPI (/api/*)                api.py
  → dashboard (polls every 2s)      dashboard/index.html
```

Each stage is decoupled: detectors only write through `storage`, the API only
reads from it. The `devices`/`alerts` schema in `storage.py` is the contract
between the detection side and the dashboard side.

## Files

```
storage.py              SQLite schema + thread-safe helpers (the contract)
oui.py                  MAC → vendor lookup (drop in oui.txt to extend)
detectors/
  arp_spoof.py          ARP spoof detection
  device_discovery.py   new-device detection
  port_scan.py          port-scan detection
  deauth.py             deauth-flood detection (monitor mode)
sniffer.py              threaded capture engine, wires detectors → storage
api.py                  FastAPI backend + serves the dashboard
dashboard/index.html    single-page live dashboard
run.py                  starts sniffers + API together
requirements.txt
```

## Setup (Ubuntu on the Pi)

```bash
sudo apt update
sudo apt install -y python3-venv python3-pip aircrack-ng nmap iw tcpdump net-tools git
python3 -m venv ~/watchdog-env
source ~/watchdog-env/bin/activate
pip install -r requirements.txt
```

## Running

Packet capture needs root. Point `sudo` at the **venv's** Python (plain
`sudo python3` uses system Python and won't find Scapy):

```bash
# find your interface and gateway
ip addr                      # your normal iface, e.g. wlan0
ip route | grep default      # gateway IP

sudo ~/watchdog-env/bin/python3 run.py --iface wlan0 --gateway 192.168.1.1
```

Then open **http://<pi-ip>:8000** from your laptop.

Run without `sudo` every time by granting the capability once:
```bash
sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f ~/watchdog-env/bin/python3)
```

### Enabling deauth detection (monitor mode)

Ubuntu Desktop runs NetworkManager, which fights monitor mode. Free the
adapter, then enable monitor mode, then pass it with `--monitor`:

```bash
sudo airmon-ng check kill
sudo airmon-ng start wlan1          # creates wlan1mon
sudo ~/watchdog-env/bin/python3 run.py --iface wlan0 --monitor wlan1mon --gateway 192.168.1.1
```
Re-enable normal networking afterward with `sudo systemctl restart NetworkManager`.

## Testing it (the demo)

From another machine on **your own** test network:

```bash
# port scan — harmless, no side effects
nmap -p 1-1000 <pi-ip>

# ARP spoof — targets ONLY the Pi; heals on Ctrl-C
sudo apt install dsniff
sudo arpspoof -i <iface> -t <pi-ip> <gateway-ip>

# deauth (isolated network only — knocks nearby devices off the channel)
sudo aireplay-ng --deauth 50 -a <ap-bssid> wlan1mon
```

Each should appear on the dashboard within a couple of seconds.

**Ethics:** run attacks only on a network you own. Never on the campus Wi-Fi.
Deauth testing disrupts every device on the channel — isolated test network only.

## Tuning (where the real engineering is)

Thresholds live at the top of each detector:
- `arp_spoof.py` — `BURST_WINDOW`, `BURST_THRESHOLD`
- `port_scan.py` — `WINDOW`, `THRESHOLD`, `COOLDOWN`
- `deauth.py` — `WINDOW`, `THRESHOLD`, `COOLDOWN`

Lower = more sensitive (more false positives); higher = more misses. The
evaluation is about finding the balance: run each attack N times, record
detection rate, false positives, and latency, then adjust.

## Team split

- **Detection & Pi** — `sniffer.py`, `detectors/`, monitor mode, `oui.py`
- **Backend & dashboard** — `api.py`, `dashboard/`, schema review
- **Testing, docs & demo** — attack scripts, threshold tuning, evaluation table, report
