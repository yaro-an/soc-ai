"""SQLite schema and resilient database helpers."""
from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from common.config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_hash TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    source_ip TEXT,
    user TEXT,
    action TEXT NOT NULL,
    raw_log TEXT NOT NULL,
    source_type TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    processed INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_events_processed ON events(processed, id);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_source ON events(source_type, action, source_ip);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    rule_title TEXT NOT NULL,
    rule_severity TEXT NOT NULL,
    dedup_key TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'new',
    triage_json TEXT,
    triaged INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY(event_id) REFERENCES events(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_alerts_triaged ON alerts(triaged, id);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(rule_severity, created_at);
"""


def connect(path: Path | str = DB_PATH) -> sqlite3.Connection:
    """Open a configured SQLite connection."""
    db_path = Path(path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def init_db(path: Path | str = DB_PATH) -> None:
    """Create the database schema if it does not already exist."""
    with connect(path) as conn:
        conn.executescript(SCHEMA)


@contextmanager
def db_session(path: Path | str = DB_PATH) -> Iterator[sqlite3.Connection]:
    """Yield a transaction and retry briefly if SQLite is busy."""
    conn = connect(path)
    try:
        yield conn
        for attempt in range(6):
            try:
                conn.commit()
                break
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc).lower() or attempt == 5:
                    raise
                time.sleep(0.1 * (attempt + 1))
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    """Convert a SQLite row and decode JSON fields."""
    if row is None:
        return None
    data = dict(row)
    for key in ("metadata_json", "triage_json"):
        if key in data:
            raw = data.pop(key)
            data[key.removesuffix("_json")] = json.loads(raw) if raw else None
    return data
