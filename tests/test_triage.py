from llm_agent.triage import deterministic_triage


def test_deterministic_triage_is_valid() -> None:
    alert = {"rule_id": "SSH-001", "rule_title": "Brute Force SSH", "rule_severity": "HIGH"}
    event = {"source_ip": "203.0.113.5"}
    result = deterministic_triage(alert, event)
    assert result.severity == "HIGH"
    assert result.mitre_id == "T1110.001"
    assert 0 <= result.confidence <= 100
