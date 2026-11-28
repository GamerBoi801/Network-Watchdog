"""
storage.py — the single source of truth for Network Watchdog.

Every detector writes here; the API reads from here. SQLite is used because
it ships with Python, needs no server, and one file is easy to inspect and
hand in. A single module-level connection is shared across threads
(check_same_thread=False) and guarded by a lock, because several sniffer
threads write concurrently.

Two tables:
  devices  — every host we have ever seen, newest activity first
  alerts   — every detection event, newest first
"""

import sqlite3
import threading
import time
from pathlib import Path

DB_PATH = Path(__file__).with_name("watchdog.db")

_conn = sqlite3.connect(DB_PATH, check_same_thread=False)
_conn.row_factory = sqlite3.Row
_lock = threading.Lock()


def init_db():
    """Create the tables if they do not exist. Safe to call repeatedly."""
    with _lock:
        _conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS devices (
                mac         TEXT PRIMARY KEY,
                ip          TEXT,
                vendor      TEXT,
                first_seen  REAL NOT NULL,
                last_seen   REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ts          REAL NOT NULL,
                kind        TEXT NOT NULL,      -- arp_spoof | new_device | port_scan | deauth
                severity    TEXT NOT NULL,      -- info | warning | critical
                source      TEXT,               -- IP or MAC the event is about
                message     TEXT NOT NULL       -- human-readable one-liner
            );
            """
        )
        _conn.commit()


def upsert_device(mac, ip=None, vendor=None):
    """Record that we saw this hardware address, updating last_seen.

    Returns True if this MAC was brand new (useful for new-device alerting).
    """
    now = time.time()
    with _lock:
        row = _conn.execute("SELECT mac FROM devices WHERE mac = ?", (mac,)).fetchone()
        if row is None:
            _conn.execute(
                "INSERT INTO devices (mac, ip, vendor, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?)",
                (mac, ip, vendor, now, now),
            )
            _conn.commit()
            return True
        # Existing device: refresh ip/vendor if we now know them, bump last_seen.
        _conn.execute(
            "UPDATE devices SET "
            "ip = COALESCE(?, ip), "
            "vendor = COALESCE(?, vendor), "
            "last_seen = ? "
            "WHERE mac = ?",
            (ip, vendor, now, mac),
        )
        _conn.commit()
        return False


def add_alert(kind, message, severity="warning", source=None):
    """Store one detection event."""
    now = time.time()
    with _lock:
        cur = _conn.execute(
            "INSERT INTO alerts (ts, kind, severity, source, message) "
            "VALUES (?, ?, ?, ?, ?)",
            (now, kind, severity, source, message),
        )
        _conn.commit()
        return cur.lastrowid


def get_devices():
    with _lock:
        rows = _conn.execute(
            "SELECT * FROM devices ORDER BY last_seen DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def get_alerts(limit=200, since_id=0):
    """Newest alerts first. since_id lets the dashboard fetch only new ones."""
    with _lock:
        rows = _conn.execute(
            "SELECT * FROM alerts WHERE id > ? ORDER BY id DESC LIMIT ?",
            (since_id, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def get_stats():
    with _lock:
        n_dev = _conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        n_alert = _conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        by_kind = _conn.execute(
            "SELECT kind, COUNT(*) AS n FROM alerts GROUP BY kind"
        ).fetchall()
    return {
        "devices": n_dev,
        "alerts": n_alert,
        "by_kind": {r["kind"]: r["n"] for r in by_kind},
    }


if __name__ == "__main__":
    # Quick self-test: seed a little data and print it back.
    init_db()
    was_new = upsert_device("de:ad:be:ef:00:99", "192.168.1.37", "Intel")
    add_alert("new_device", "New device joined: 192.168.1.37 (Intel)",
              severity="info", source="192.168.1.37")
    add_alert("arp_spoof",
              "ARP spoof: 192.168.1.1 moved to de:ad:be:ef:00:99",
              severity="critical", source="192.168.1.1")
    print("new device?", was_new)
    print("stats:", get_stats())
    for a in get_alerts():
        print(a)
