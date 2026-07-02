"""Load Sigma-like YAML rules and evaluate normalized events."""
from __future__ import annotations

import ipaddress
import json
import logging
import math
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import yaml
from sigma.collection import SigmaCollection

LOGGER = logging.getLogger(__name__)
SEVERITY_MAP = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "informational": "INFO", "info": "INFO"}


@dataclass(slots=True)
class Rule:
    rule_id: str
    title: str
    level: str
    tags: list[str]
    matcher: dict[str, Any]
    raw: dict[str, Any]


def load_rules(directory: Path) -> list[Rule]:
    """Load every YAML rule in a directory."""
    rules: list[Rule] = []
    for path in sorted(directory.glob("*.yml")):
        content = path.read_text(encoding="utf-8")
        try:
            SigmaCollection.from_yaml(content)
        except Exception as exc:
            LOGGER.warning("Ignored Sigma-invalid rule %s: %s", path, exc)
            continue
        raw = yaml.safe_load(content)
        if not isinstance(raw, dict) or not raw.get("id") or not raw.get("socai"):
            LOGGER.warning("Ignored invalid rule: %s", path)
            continue
        rules.append(
            Rule(
                rule_id=str(raw["socai"].get("rule_id", raw["id"])),
                title=str(raw.get("title", raw["id"])),
                level=SEVERITY_MAP.get(str(raw.get("level", "medium")).lower(), "MEDIUM"),
                tags=[str(tag) for tag in raw.get("tags", [])],
                matcher=dict(raw["socai"]),
                raw=raw,
            )
        )
    return rules


def _field(event: dict[str, Any], name: str) -> Any:
    if name.startswith("metadata."):
        return event.get("metadata", {}).get(name.split(".", 1)[1])
    return event.get(name)


def _base_match(event: dict[str, Any], matcher: dict[str, Any]) -> bool:
    if matcher.get("source_type") and event.get("source_type") != matcher["source_type"]:
        return False
    if matcher.get("action") and event.get("action") != matcher["action"]:
        return False
    return True


def _conditions_match(event: dict[str, Any], conditions: list[dict[str, Any]]) -> bool:
    for condition in conditions:
        value = _field(event, str(condition["field"]))
        operator = condition.get("operator", "equals")
        expected = condition.get("value")
        if operator == "equals" and value != expected:
            return False
        if operator == "contains" and str(expected).lower() not in str(value or "").lower():
            return False
        if operator == "regex" and not re.search(str(expected), str(value or ""), re.IGNORECASE):
            return False
        if operator == "in" and value not in list(expected or []):
            return False
    return True


def _event_time(event: dict[str, Any]) -> datetime:
    raw = str(event["timestamp"]).replace("Z", "+00:00")
    return datetime.fromisoformat(raw)


def _threshold_match(conn, event: dict[str, Any], matcher: dict[str, Any]) -> bool:  # noqa: ANN001
    if not _base_match(event, matcher):
        return False
    event_time = _event_time(event)
    start = (event_time - timedelta(seconds=int(matcher.get("window_seconds", 60)))).isoformat()
    rows = conn.execute(
        """
        SELECT * FROM events
        WHERE timestamp >= ? AND timestamp <= ? AND source_type = ? AND action = ?
        ORDER BY timestamp ASC
        """,
        (start, event["timestamp"], matcher.get("source_type"), matcher.get("action")),
    ).fetchall()
    group_by = matcher.get("group_by")
    candidates: list[dict[str, Any]] = []
    for row in rows:
        candidate = dict(row)
        candidate["metadata"] = json.loads(candidate.pop("metadata_json") or "{}")
        if group_by and _field(candidate, group_by) != _field(event, group_by):
            continue
        candidates.append(candidate)
    distinct_field = matcher.get("distinct_field")
    if distinct_field:
        count = len({_field(item, distinct_field) for item in candidates})
    else:
        count = len(candidates)
    return count >= int(matcher.get("threshold", 1))


def _ip_outside_match(event: dict[str, Any], matcher: dict[str, Any]) -> bool:
    if not _base_match(event, matcher):
        return False
    value = _field(event, matcher.get("field", "source_ip"))
    if not value:
        return False
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        return False
    allowed = [ipaddress.ip_network(item, strict=False) for item in matcher.get("allowed_cidrs", [])]
    return not any(address in network for network in allowed)


def rule_matches(conn, event: dict[str, Any], rule: Rule) -> bool:  # noqa: ANN001
    """Evaluate one rule against one normalized event."""
    matcher_type = rule.matcher.get("type", "conditions")
    if matcher_type == "threshold":
        return _threshold_match(conn, event, rule.matcher)
    if matcher_type == "ip_outside":
        return _ip_outside_match(event, rule.matcher)
    return _base_match(event, rule.matcher) and _conditions_match(event, rule.matcher.get("conditions", []))


def dedup_key(event: dict[str, Any], rule: Rule) -> str:
    """Create a stable alert deduplication key."""
    if rule.matcher.get("type") == "threshold":
        window = max(1, int(rule.matcher.get("window_seconds", 60)))
        bucket = math.floor(_event_time(event).timestamp() / window)
        group = _field(event, rule.matcher.get("group_by", "source_ip"))
        return f"{rule.rule_id}:{group}:{bucket}"
    return f"{rule.rule_id}:event:{event['id']}"


def process_event(conn, event: dict[str, Any], rules: list[Rule]) -> int:  # noqa: ANN001
    """Evaluate all rules, insert alerts, and mark an event processed."""
    created = 0
    for rule in rules:
        if not rule_matches(conn, event, rule):
            continue
        cursor = conn.execute(
            """
            INSERT OR IGNORE INTO alerts
            (event_id, rule_id, rule_title, rule_severity, dedup_key)
            VALUES (?, ?, ?, ?, ?)
            """,
            (event["id"], rule.rule_id, rule.title, rule.level, dedup_key(event, rule)),
        )
        created += int(cursor.rowcount == 1)
    conn.execute("UPDATE events SET processed = 1 WHERE id = ?", (event["id"],))
    return created
