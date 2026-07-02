from parser.parsers import parse_json_line, parse_ssh_line, parse_web_line, parse_windows_xml


def test_parse_failed_ssh() -> None:
    event = parse_ssh_line(
        "Jul  2 12:00:00 srv sshd[123]: Failed password for invalid user admin from 203.0.113.5 port 55221 ssh2"
    )
    assert event is not None
    assert event["action"] == "login_failed"
    assert event["source_ip"] == "203.0.113.5"
    assert event["user"] == "admin"


def test_parse_accepted_root_ssh() -> None:
    event = parse_ssh_line(
        "Jul  2 12:00:01 srv sshd[124]: Accepted publickey for root from 198.51.100.2 port 55222 ssh2"
    )
    assert event is not None
    assert event["action"] == "login_success"
    assert event["user"] == "root"
    assert event["metadata"]["auth_method"] == "publickey"


def test_parse_web_combined() -> None:
    event = parse_web_line(
        '198.51.100.3 - - [02/Jul/2026:12:00:00 +0200] "GET /../../etc/passwd HTTP/1.1" 403 10 "-" "Nikto/2.5"'
    )
    assert event is not None
    assert event["source_type"] == "web"
    assert event["metadata"]["path"] == "/../../etc/passwd"
    assert event["metadata"]["user_agent"] == "Nikto/2.5"


def test_parse_generic_json() -> None:
    event = parse_json_line(
        '{"timestamp":"2026-07-02T12:00:00+00:00","src_ip":"192.0.2.1","action":"connection","source_type":"network","dst_port":443}'
    )
    assert event is not None
    assert event["source_ip"] == "192.0.2.1"
    assert event["metadata"]["dst_port"] == 443


def test_parse_windows_xml() -> None:
    xml = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4720</EventID><TimeCreated SystemTime="2026-07-02T10:00:00Z"/></System>
      <EventData><Data Name="TargetUserName">demo-user</Data><Data Name="IpAddress">192.0.2.8</Data></EventData>
    </Event>
    """
    events = parse_windows_xml(xml)
    assert len(events) == 1
    assert events[0]["action"] == "event_4720"
    assert events[0]["user"] == "demo-user"
