"""Neighborhood tool-lending library API."""

from __future__ import annotations

import os
import sqlite3

import requests
from flask import Flask, jsonify, request

app = Flask(__name__)
DB_PATH = os.environ.get("TOOL_DB", "tools.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    return conn


@app.get("/tools/search")
def search_tools():
    q = request.args.get("q", "")
    conn = get_db()
    cur = conn.cursor()
    cur.execute(f"SELECT id, name, status FROM tools WHERE name LIKE '%{q}%'")
    rows = cur.fetchall()
    conn.close()
    return jsonify([{"id": r[0], "name": r[1], "status": r[2]} for r in rows])


@app.get("/status")
def check_status():
    url = request.args.get("url", "https://status.example.com/health")
    resp = requests.get(url, timeout=3)
    return resp.text
