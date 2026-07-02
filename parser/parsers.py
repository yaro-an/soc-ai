"""Parsers that normalize supported log formats into SOC-AI events."""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from typing import Any

IP = r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})"
SSH_FAILED = re.compile(
    rf"^(?P<ts>\w{{3}}\s+\d{{1,2}}\s+\d{{2}}:\d{{2}}:\d{{2}}).*sshd\[\d+\]: "
    rf"Failed password for (?:invalid user )?(?P<user>\S+) from {IP} port (?P<port>\d+)",
)
SSH_ACCEPTED = re.compile(
    rf"^(?P<ts>\w{{3}}\s+\d{{1,2}}\s+\d{{2}}:\d{{2}}:\d{{2}}).*sshd\[\d+\]: "
    rf"Accepted (?P<method>password|publickey) for (?P<user>\S+) from {IP} port (?P<port>\d+)",
)
APACHE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) '
    r'(?P<protocol>[^"]+)" (?P<status>\d{3}) (?P<size>\S+)(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)


def _iso_now() -> str:
    return datetime.now(UTC).isoformat()


def _syslog_timestamp(value: str) -> str:
    try:
        current = datetime.now(UTC)
        parsed = datetime.strptime(f"{current.year} {value}", "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)
        return parsed.isoformat()
    except ValueError:
        return _iso_now()


def _apache_timestamp(value: str) -> str:
    try:
        return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC).isoformat()
    except ValueError:
        return _iso_now()


def parse_ssh_line(line: str) -> dict[str, Any] | None:
    """Parse one OpenSSH auth log line."""
    match = SSH_FAILED.search(line)
    if match:
        data = match.groupdict()
        return {
            "timestamp": _syslog_timestamp(data["ts"]),
            "source_ip": data["ip"],
            "user": data["user"],
            "action": "login_failed",
            "raw_log": line.rstrip(),
            "source_type": "ssh",
            "metadata": {"source_port": int(data["port"]), "result": "failure"},
        }

    match = SSH_ACCEPTED.search(line)
    if match:
        data = match.groupdict()
        return {
            "timestamp": _syslog_timestamp(data["ts"]),
            "source_ip": data["ip"],
            "user": data["user"],
            "action": "login_success",
            "raw_log": line.rstrip(),
            "source_type": "ssh",
            "metadata": {
                "source_port": int(data["port"]),
                "result": "success",
                "auth_method": data["method"],
            },
        }
    return None


def parse_web_line(line: str) -> dict[str, Any] | None:
    """Parse an Apache/Nginx combined access log line."""
    match = APACHE.search(line)
    if not match:
        return None
    data = match.groupdict()
    return {
        "timestamp": _apache_timestamp(data["ts"]),
        "source_ip": data["ip"],
        "user": None if data["user"] == "-" else data["user"],
        "action": "http_request",
        "raw_log": line.rstrip(),
        "source_type": "web",
        "metadata": {
            "method": data["method"],
            "path": data["path"],
            "protocol": data["protocol"],
            "status": int(data["status"]),
            "user_agent": data.get("ua") or "",
            "referer": data.get("referer") or "",
        },
    }


def parse_json_line(line: str) -> dict[str, Any] | None:
    """Parse a generic JSON line and map common field aliases."""
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    reserved = {"timestamp", "source_ip", "src_ip", "user", "username", "action", "raw_log", "source_type", "metadata"}
    metadata = {**{k: v for k, v in data.items() if k not in reserved}, **metadata}
    return {
        "timestamp": str(data.get("timestamp") or _iso_now()),
        "source_ip": data.get("source_ip") or data.get("src_ip"),
        "user": data.get("user") or data.get("username"),
        "action": str(data.get("action") or "generic_event"),
        "raw_log": str(data.get("raw_log") or line.rstrip()),
        "source_type": str(data.get("source_type") or "json"),
        "metadata": metadata,
    }


def parse_windows_xml(xml_text: str) -> list[dict[str, Any]]:
    """Parse one or more Windows Event Log XML Event elements."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    events = [root] if root.tag.endswith("Event") else [node for node in root.iter() if node.tag.endswith("Event")]
    parsed: list[dict[str, Any]] = []
    for event in events:
        event_id = None
        timestamp = _iso_now()
        provider = ""
        metadata: dict[str, Any] = {}
        for node in event.iter():
            tag = node.tag.split("}")[-1]
            if tag == "EventID" and node.text:
                event_id = node.text.strip()
            elif tag == "TimeCreated":
                timestamp = node.attrib.get("SystemTime", timestamp)
            elif tag == "Provider":
                provider = node.attrib.get("Name", "")
            elif tag == "Data" and node.text:
                metadata[node.attrib.get("Name", f"data_{len(metadata)}")] = node.text.strip()
        if event_id:
            metadata.update({"event_id": int(event_id), "provider": provider})
            parsed.append(
                {
                    "timestamp": timestamp,
                    "source_ip": metadata.get("IpAddress") or metadata.get("SourceNetworkAddress"),
                    "user": metadata.get("SubjectUserName") or metadata.get("TargetUserName"),
                    "action": f"event_{event_id}",
                    "raw_log": ET.tostring(event, encoding="unicode"),
                    "source_type": "windows",
                    "metadata": metadata,
                }
            )
    return parsed


def parse_line(line: str, source_hint: str = "auto") -> dict[str, Any] | None:
    """Try the requested parser, then fall back to automatic detection."""
    source_hint = source_hint.lower()
    if source_hint in {"ssh", "auth"}:
        return parse_ssh_line(line)
    if source_hint in {"web", "apache", "nginx"}:
        return parse_web_line(line)
    if source_hint == "json":
        return parse_json_line(line)
    return parse_json_line(line) or parse_ssh_line(line) or parse_web_line(line)
