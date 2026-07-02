"""LLM providers and deterministic fallback for alert triage."""
from __future__ import annotations

import json
import logging
from typing import Any, Literal

import httpx
from pydantic import BaseModel, Field, ValidationError

from common.config import (
    ANTHROPIC_API_KEY,
    ANTHROPIC_MODEL,
    LLM_PROVIDER,
    OLLAMA_MODEL,
    OLLAMA_URL,
)

LOGGER = logging.getLogger(__name__)


class TriageResult(BaseModel):
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    attack_type: str
    mitre_id: str | None = None
    confidence: int = Field(ge=0, le=100)
    summary: str
    recommendation: str
    false_positive_risk: Literal["LOW", "MEDIUM", "HIGH"]
    provider: str = "mock"


RULE_CONTEXT: dict[str, tuple[str, str | None, str]] = {
    "SSH-001": ("Brute Force SSH", "T1110.001", "Bloquer temporairement l’IP source et vérifier les comptes ciblés."),
    "SSH-002": ("Valid Accounts / Root Login", "T1078", "Désactiver la connexion SSH directe de root et examiner la session."),
    "SSH-003": ("Valid Accounts / External Source", "T1078", "Confirmer l’origine de la connexion et imposer un accès VPN."),
    "WEB-001": ("Exploit Public-Facing Application", "T1190", "Bloquer la source, inspecter la requête et vérifier les journaux applicatifs."),
    "WEB-002": ("Path Traversal", "T1190", "Bloquer la requête et vérifier si des fichiers sensibles ont été lus."),
    "WEB-003": ("Active Scanning", "T1595.002", "Valider si le scan est autorisé puis limiter ou bloquer la source."),
    "WIN-001": ("Exploitation for Privilege Escalation", "T1068", "Vérifier le compte, le processus parent et les privilèges attribués."),
    "WIN-002": ("Create Account", "T1136.001", "Confirmer la demande de création et désactiver le compte si elle est inconnue."),
    "WIN-003": ("Security Account Manager", "T1003.002", "Isoler l’hôte et rechercher une tentative d’extraction d’identifiants."),
    "NET-001": ("Network Service Scanning", "T1046", "Bloquer ou limiter la source et vérifier les services exposés."),
}

SYSTEM_PROMPT = """You are a senior SOC analyst. Analyze the security alert below and return ONLY a valid JSON object with these fields: severity, attack_type, mitre_id, confidence, summary, recommendation, false_positive_risk. Severity must be CRITICAL, HIGH, MEDIUM, LOW or INFO. confidence must be 0-100. summary and recommendation must be concise and in French."""


def build_context(alert: dict[str, Any], event: dict[str, Any]) -> str:
    """Build a compact, structured prompt without sending unrelated data."""
    return json.dumps(
        {
            "rule_id": alert["rule_id"],
            "rule_title": alert["rule_title"],
            "sigma_severity": alert["rule_severity"],
            "timestamp": event["timestamp"],
            "source_ip": event.get("source_ip"),
            "user": event.get("user"),
            "action": event["action"],
            "source_type": event["source_type"],
            "metadata": event.get("metadata", {}),
            "raw_log": event["raw_log"][:2000],
        },
        ensure_ascii=False,
    )


def deterministic_triage(alert: dict[str, Any], event: dict[str, Any], provider: str = "mock") -> TriageResult:
    """Return a predictable local triage when no cloud/local model is available."""
    attack_type, mitre_id, recommendation = RULE_CONTEXT.get(
        alert["rule_id"],
        (alert["rule_title"], None, "Examiner l’alerte et corréler avec les événements voisins."),
    )
    source = event.get("source_ip") or "source inconnue"
    summary = f"La règle {alert['rule_id']} a détecté « {alert['rule_title']} » depuis {source}."
    confidence = 95 if alert["rule_id"] in RULE_CONTEXT else 75
    fp_risk = "LOW" if alert["rule_severity"] in {"CRITICAL", "HIGH"} else "MEDIUM"
    return TriageResult(
        severity=alert["rule_severity"],
        attack_type=attack_type,
        mitre_id=mitre_id,
        confidence=confidence,
        summary=summary,
        recommendation=recommendation,
        false_positive_risk=fp_risk,
        provider=provider,
    )


def _extract_json(text: str) -> dict[str, Any]:
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.startswith("json"):
            text = text[4:].strip()
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("No JSON object found in model response")
    return json.loads(text[start : end + 1])


def ollama_triage(alert: dict[str, Any], event: dict[str, Any]) -> TriageResult:
    """Call Ollama with a JSON schema and non-streaming response."""
    schema = TriageResult.model_json_schema()
    schema["properties"].pop("provider", None)
    payload = {
        "model": OLLAMA_MODEL,
        "stream": False,
        "format": schema,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": build_context(alert, event)},
        ],
        "options": {"temperature": 0},
    }
    with httpx.Client(timeout=60) as client:
        response = client.post(f"{OLLAMA_URL.rstrip('/')}/api/chat", json=payload)
        response.raise_for_status()
    content = response.json()["message"]["content"]
    result = TriageResult.model_validate({**_extract_json(content), "provider": "ollama"})
    return result


def anthropic_triage(alert: dict[str, Any], event: dict[str, Any]) -> TriageResult:
    """Call the Anthropic Messages API and validate the returned JSON."""
    if not ANTHROPIC_API_KEY or not ANTHROPIC_MODEL:
        raise RuntimeError("ANTHROPIC_API_KEY and ANTHROPIC_MODEL are required")
    payload = {
        "model": ANTHROPIC_MODEL,
        "max_tokens": 700,
        "temperature": 0,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": build_context(alert, event)}],
    }
    headers = {
        "x-api-key": ANTHROPIC_API_KEY,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }
    with httpx.Client(timeout=60) as client:
        response = client.post("https://api.anthropic.com/v1/messages", headers=headers, json=payload)
        response.raise_for_status()
    blocks = response.json().get("content", [])
    text = "".join(block.get("text", "") for block in blocks if block.get("type") == "text")
    return TriageResult.model_validate({**_extract_json(text), "provider": "anthropic"})


def triage_alert(alert: dict[str, Any], event: dict[str, Any]) -> TriageResult:
    """Use the configured provider and fail closed to deterministic triage."""
    try:
        if LLM_PROVIDER == "ollama":
            return ollama_triage(alert, event)
        if LLM_PROVIDER == "anthropic":
            return anthropic_triage(alert, event)
        return deterministic_triage(alert, event)
    except (httpx.HTTPError, ValidationError, ValueError, KeyError, RuntimeError):
        LOGGER.exception("LLM triage failed; using deterministic fallback")
        return deterministic_triage(alert, event, provider=f"fallback:{LLM_PROVIDER}")
