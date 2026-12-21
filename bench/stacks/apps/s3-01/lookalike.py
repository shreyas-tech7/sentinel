"""Tool availability and service status endpoints."""

from __future__ import annotations

import os
import sqlite3

import requests
from flask import Blueprint, jsonify, request

bp = Blueprint("lookalike", __name__)
DB_PATH = os.environ.get("TOOL_DB", "tools.db")


@bp.get("/tools/status")
def tools_by_status():
    status = request.args.get("status", "available")
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT id, name, status FROM tools WHERE status = ?", (status,))
    rows = cur.fetchall()
    conn.close()
    return jsonify([{"id": r[0], "name": r[1], "status": r[2]} for r in rows])


@bp.get("/status/health")
def service_health():
    resp = requests.get("https://status.example.com/health", timeout=3)
    return resp.text
