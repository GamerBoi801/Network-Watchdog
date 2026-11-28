"""
api.py — the FastAPI backend.

It is a thin read-only view over storage.py, plus it serves the single-page
dashboard. The sniffer writes; the API only reads. Endpoints:

  GET /api/stats              summary counts
  GET /api/devices           every known device, newest activity first
  GET /api/alerts?since_id=N  alerts newer than id N (for incremental polling)
  GET /                       the dashboard page

Run on its own for development (serves with seeded/live DB):
    uvicorn api:app --host 0.0.0.0 --port 8000
Normally you start it via run.py, which also launches the sniffers.
"""

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

import storage

storage.init_db()

app = FastAPI(title="Network Watchdog")

DASHBOARD = Path(__file__).with_name("dashboard")


@app.get("/api/stats")
def stats():
    return storage.get_stats()


@app.get("/api/devices")
def devices():
    return storage.get_devices()


@app.get("/api/alerts")
def alerts(since_id: int = 0, limit: int = 200):
    return storage.get_alerts(limit=limit, since_id=since_id)


@app.get("/")
def index():
    return FileResponse(DASHBOARD / "index.html")


# Serve any other static assets (none needed today, but handy to have).
app.mount("/static", StaticFiles(directory=DASHBOARD), name="static")
