"""SOC-AI REST API."""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from common.config import CORS_ORIGINS, DB_PATH, DEMO_MODE
from common.database import connect, init_db
from parser.service import insert_event

app = FastAPI(
    title="SOC-AI API",
    version="1.0.0",
    description="API de consultation et d'export des alertes SOC-AI.",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ManualEvent(BaseModel):
    timestamp: str | None = None
    source_ip: str | None = None
    user: str | None = None
    action: str
    raw_log: str
    source_type: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class AlertStatus(BaseModel):
    status: Literal["new", "triaged", "acknowledged", "closed"]


@app.on_event("startup")
def startup() -> None:
    init_db(DB_PATH)


def _hydrate_alert(row) -> dict[str, Any]:  # noqa: ANN001
    data = dict(row)
    data["metadata"] = json.loads(data.pop("metadata_json") or "{}")
    data["triage"] = json.loads(data.pop("triage_json")) if data.get("triage_json") else None
    return data


@app.get("/health")
def health() -> dict[str, str]:
    with connect(DB_PATH) as conn:
        conn.execute("SELECT 1").fetchone()
    return {"status": "ok", "service": "soc-ai-api"}


@app.get("/alerts")
def list_alerts(
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    clauses: list[str] = []
    params: list[Any] = []
    if severity:
        clauses.append("a.rule_severity = ?")
        params.append(severity.upper())
    if status:
        clauses.append("a.status = ?")
        params.append(status)
    if search:
        clauses.append("(a.rule_title LIKE ? OR e.source_ip LIKE ? OR e.user LIKE ? OR e.raw_log LIKE ?)")
        wildcard = f"%{search}%"
        params.extend([wildcard, wildcard, wildcard, wildcard])
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with connect(DB_PATH) as conn:
        total = conn.execute(
            f"SELECT COUNT(*) FROM alerts a JOIN events e ON e.id = a.event_id {where}", params
        ).fetchone()[0]
        rows = conn.execute(
            f"""
            SELECT a.*, e.timestamp, e.source_ip, e.user, e.action, e.raw_log,
                   e.source_type, e.metadata_json
            FROM alerts a JOIN events e ON e.id = a.event_id
            {where}
            ORDER BY e.timestamp DESC, a.id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset],
        ).fetchall()
    return {"items": [_hydrate_alert(row) for row in rows], "total": total, "limit": limit, "offset": offset}


@app.get("/alerts/{alert_id}")
def get_alert(alert_id: int) -> dict[str, Any]:
    with connect(DB_PATH) as conn:
        row = conn.execute(
            """
            SELECT a.*, e.timestamp, e.source_ip, e.user, e.action, e.raw_log,
                   e.source_type, e.metadata_json
            FROM alerts a JOIN events e ON e.id = a.event_id WHERE a.id = ?
            """,
            (alert_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Alerte introuvable")
    return _hydrate_alert(row)


@app.patch("/alerts/{alert_id}/status")
def update_alert_status(alert_id: int, body: AlertStatus) -> dict[str, Any]:
    with connect(DB_PATH) as conn:
        cursor = conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (body.status, alert_id))
        conn.commit()
    if cursor.rowcount != 1:
        raise HTTPException(status_code=404, detail="Alerte introuvable")
    return {"id": alert_id, "status": body.status}


@app.get("/stats")
def stats(hours: int = Query(default=24, ge=1, le=24 * 365)) -> dict[str, Any]:
    since = (datetime.now(UTC) - timedelta(hours=hours)).isoformat()
    with connect(DB_PATH) as conn:
        rows = conn.execute(
            """
            SELECT rule_severity, COUNT(*) AS count
            FROM alerts a JOIN events e ON e.id = a.event_id
            WHERE e.timestamp >= ? GROUP BY rule_severity
            """,
            (since,),
        ).fetchall()
        total_events = conn.execute("SELECT COUNT(*) FROM events WHERE timestamp >= ?", (since,)).fetchone()[0]
    counts = {level: 0 for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]}
    counts.update({row["rule_severity"]: row["count"] for row in rows})
    return {"hours": hours, "alerts": counts, "total_alerts": sum(counts.values()), "total_events": total_events}


@app.get("/export")
def export_alerts(severity: str | None = None) -> JSONResponse:
    params: list[Any] = []
    where = ""
    if severity:
        where = "WHERE a.rule_severity = ?"
        params.append(severity.upper())
    with connect(DB_PATH) as conn:
        rows = conn.execute(
            f"""
            SELECT a.*, e.timestamp, e.source_ip, e.user, e.action, e.raw_log,
                   e.source_type, e.metadata_json
            FROM alerts a JOIN events e ON e.id = a.event_id
            {where} ORDER BY e.timestamp DESC, a.id DESC
            """,
            params,
        ).fetchall()
    payload = [_hydrate_alert(row) for row in rows]
    return JSONResponse(
        content=payload,
        headers={"Content-Disposition": "attachment; filename=soc-ai-alerts.json"},
    )


@app.post("/events", status_code=201)
def ingest_event(body: ManualEvent) -> dict[str, Any]:
    event = body.model_dump()
    event["timestamp"] = event["timestamp"] or datetime.now(UTC).isoformat()
    return {"inserted": insert_event(event)}


def _demo_events() -> list[dict[str, Any]]:
    now = datetime.now(UTC)
    events: list[dict[str, Any]] = []
    for index in range(6):
        timestamp = (now + timedelta(milliseconds=index * 100)).isoformat()
        events.append(
            {
                "timestamp": timestamp,
                "source_ip": "203.0.113.45",
                "user": "admin",
                "action": "login_failed",
                "raw_log": f"Demo sshd: Failed password for admin from 203.0.113.45 attempt {index + 1}",
                "source_type": "ssh",
                "metadata": {"result": "failure", "source_port": 50000 + index},
            }
        )
    events.extend(
        [
            {
                "timestamp": (now + timedelta(seconds=1)).isoformat(),
                "source_ip": "198.51.100.23",
                "user": "root",
                "action": "login_success",
                "raw_log": "Demo sshd: Accepted password for root from 198.51.100.23",
                "source_type": "ssh",
                "metadata": {"result": "success", "auth_method": "password"},
            },
            {
                "timestamp": (now + timedelta(seconds=2)).isoformat(),
                "source_ip": "198.51.100.52",
                "user": None,
                "action": "http_request",
                "raw_log": "GET /login?id=1%20OR%201%3D1 HTTP/1.1",
                "source_type": "web",
                "metadata": {"method": "GET", "path": "/login?id=1%20OR%201%3D1", "status": 500, "user_agent": "sqlmap/1.8"},
            },
            {
                "timestamp": (now + timedelta(seconds=3)).isoformat(),
                "source_ip": "192.0.2.71",
                "user": "SYSTEM",
                "action": "event_4672",
                "raw_log": "Windows Security Event 4672: Special privileges assigned to new logon",
                "source_type": "windows",
                "metadata": {"event_id": 4672, "SubjectUserName": "SYSTEM"},
            },
            {
                "timestamp": (now + timedelta(seconds=4)).isoformat(),
                "source_ip": "192.0.2.72",
                "user": "attacker",
                "action": "event_4663",
                "raw_log": "Windows Security Event 4663: access C:\\Windows\\System32\\config\\SAM",
                "source_type": "windows",
                "metadata": {"event_id": 4663, "ObjectName": "C:\\Windows\\System32\\config\\SAM"},
            },
        ]
    )
    for port in range(1, 23):
        events.append(
            {
                "timestamp": (now + timedelta(seconds=4, milliseconds=port * 10)).isoformat(),
                "source_ip": "203.0.113.88",
                "user": None,
                "action": "connection",
                "raw_log": f"Network connection attempt to port {port}",
                "source_type": "network",
                "metadata": {"dst_port": port, "dst_ip": "10.0.0.10"},
            }
        )
    return events


@app.post("/demo/seed")
def seed_demo() -> dict[str, int]:
    if not DEMO_MODE:
        raise HTTPException(status_code=403, detail="Mode démo désactivé")
    inserted = sum(insert_event(event) for event in _demo_events())
    return {"inserted": inserted}


@app.delete("/demo/reset")
def reset_demo() -> dict[str, str]:
    if not DEMO_MODE:
        raise HTTPException(status_code=403, detail="Mode démo désactivé")
    with connect(DB_PATH) as conn:
        conn.execute("DELETE FROM alerts")
        conn.execute("DELETE FROM events")
        conn.commit()
    return {"status": "reset"}
