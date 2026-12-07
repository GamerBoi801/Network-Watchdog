#!/usr/bin/env bash
#
# attack-demo.sh — run the demo attacks against the Network Watchdog Pi.
# RUN THIS ON THE ATTACKER LAPTOP, not on the Pi.
#
# It asks for the Pi's IP, auto-detects your gateway + interface, then gives
# a menu so you can fire each attack on cue while recording the dashboard.
#
# ETHICS: only against your own Pi on your own/isolated network. Never the
# campus or a shared Wi-Fi.
#
set -uo pipefail

# --- auto-detected defaults (never fatal) ---
DET_IFACE="$(ip route 2>/dev/null | awk '/^default/ {print $5; exit}' || true)"
DET_GW="$(ip route 2>/dev/null | awk '/^default/ {print $3; exit}' || true)"

is_ip() { [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; }

# --- ask for the Pi IP (required) ---
PI_IP=""
while ! is_ip "${PI_IP}"; do
  read -r -p "Raspberry Pi IP address (the target): " PI_IP
  is_ip "$PI_IP" || echo "  that's not a valid IPv4 address, try again"
done

# --- interface (your laptop's Wi-Fi) ---
read -r -p "Your Wi-Fi interface [${DET_IFACE:-wlan0}]: " IFACE
IFACE="${IFACE:-${DET_IFACE:-wlan0}}"

# --- gateway (router) ---
GATEWAY=""
while ! is_ip "${GATEWAY}"; do
  read -r -p "Gateway / router IP [${DET_GW:-192.168.1.1}]: " GATEWAY
  GATEWAY="${GATEWAY:-${DET_GW:-192.168.1.1}}"
  is_ip "$GATEWAY" || echo "  not a valid IPv4 address, try again"
done

echo
echo "Target Pi : $PI_IP"
echo "Interface : $IFACE"
echo "Gateway   : $GATEWAY"
echo

need() { command -v "$1" >/dev/null 2>&1 || echo "  (missing: install with: sudo apt install $2)"; }

attack_portscan() {
  echo ">>> PORT SCAN: scanning $PI_IP (expect a 'Port scan' warning on the dashboard)"
  need nmap nmap
  sudo nmap -sS -T4 -p 1-1000 "$PI_IP"
  echo ">>> done. Check the dashboard."
}

attack_arpspoof() {
  echo ">>> ARP SPOOF: telling $PI_IP that we are the gateway $GATEWAY"
  echo ">>> (expect a CRITICAL alert; runs 8s then auto-heals the network)"
  need arpspoof dsniff
  # timeout sends SIGTERM after 8s; arpspoof catches it and re-ARPs to heal.
  sudo timeout 8 arpspoof -i "$IFACE" -t "$PI_IP" "$GATEWAY" || true
  echo ">>> stopped and healed. Check the dashboard for the red alert."
}

attack_newdevice() {
  echo ">>> NEW DEVICE: randomising this laptop's MAC so it looks brand new"
  echo ">>> (expect a 'New device joined' alert when it reconnects)"
  need macchanger macchanger
  sudo ip link set "$IFACE" down
  sudo macchanger -r "$IFACE"
  sudo ip link set "$IFACE" up
  echo ">>> MAC changed. Reconnect to Wi-Fi; a new-device alert should appear."
  echo ">>> (to restore your real MAC: sudo macchanger -p $IFACE)"
}

run_all() {
  attack_portscan
  echo
  read -r -p "Press Enter for the ARP spoof..." _
  attack_arpspoof
  echo ">>> Sequence complete."
}

while true; do
  echo
  echo "=============== Network Watchdog — attack menu ==============="
  echo "  1) Port scan        (nmap)      -> warning alert"
  echo "  2) ARP spoof        (arpspoof)  -> CRITICAL alert, auto-heals"
  echo "  3) New device       (macchanger)-> info alert"
  echo "  4) Run 1 then 2 in sequence (good for recording)"
  echo "  0) Quit"
  echo "============================================================="
  read -r -p "Choose: " choice
  case "$choice" in
  1) attack_portscan ;;
  2) attack_arpspoof ;;
  3) attack_newdevice ;;
  4) run_all ;;
  0)
    echo "bye"
    exit 0
    ;;
  *) echo "  pick 1, 2, 3, 4 or 0" ;;
  esac
done
