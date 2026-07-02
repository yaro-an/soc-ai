import hashlib
import json
from pathlib import Path

from common.database import connect, init_db
from engine.rule_engine import load_rules, process_event

RULES = Path(__file__).parents[1] / "engine" / "rules"


def add_event(conn, *, timestamp: str, source_ip: str, action: str, source_type: str, metadata: dict, user: str | None = None) -> dict:
    raw = f"{source_type}:{action}:{source_ip}:{timestamp}:{metadata}"
    event_hash = hashlib.sha256(raw.encode()).hexdigest()
    cursor = conn.execute(
        """
        INSERT INTO events (event_hash, timestamp, source_ip, user, action, raw_log, source_type, metadata_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (event_hash, timestamp, source_ip, user, action, raw, source_type, json.dumps(metadata)),
    )
    return {
        "id": cursor.lastrowid,
        "timestamp": timestamp,
        "source_ip": source_ip,
        "user": user,
        "action": action,
        "raw_log": raw,
        "source_type": source_type,
        "metadata": metadata,
    }


def test_bruteforce_threshold_creates_one_alert(tmp_path) -> None:
    database = tmp_path / "test.db"
    init_db(database)
    rules = load_rules(RULES)
    ssh_rule = [rule for rule in rules if rule.rule_id == "SSH-001"]
    with connect(database) as conn:
        events = [
            add_event(
                conn,
                timestamp=f"2026-07-02T10:00:{second:02d}+00:00",
                source_ip="203.0.113.5",
                user="admin",
                action="login_failed",
                source_type="ssh",
                metadata={"result": "failure"},
            )
            for second in range(5)
        ]
        for event in events:
            process_event(conn, event, ssh_rule)
        conn.commit()
        assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 1


def test_sqli_rule_matches(tmp_path) -> None:
    database = tmp_path / "test.db"
    init_db(database)
    rules = [rule for rule in load_rules(RULES) if rule.rule_id == "WEB-001"]
    with connect(database) as conn:
        event = add_event(
            conn,
            timestamp="2026-07-02T10:00:00+00:00",
            source_ip="198.51.100.7",
            action="http_request",
            source_type="web",
            metadata={"path": "/login?id=1%20OR%201%3D1", "user_agent": "Mozilla"},
        )
        assert process_event(conn, event, rules) == 1


def test_all_ten_rules_are_present() -> None:
    rules = load_rules(RULES)
    assert {rule.rule_id for rule in rules} == {
        "SSH-001", "SSH-002", "SSH-003", "WEB-001", "WEB-002",
        "WEB-003", "WIN-001", "WIN-002", "WIN-003", "NET-001",
    }
