"""Environment-based configuration shared by SOC-AI services."""
from __future__ import annotations

import os
from pathlib import Path

DB_PATH = Path(os.getenv("DB_PATH", "/data/socai.db"))
LOG_DIR = Path(os.getenv("LOG_DIR", "/logs"))
RULES_DIR = Path(os.getenv("RULES_DIR", "/app/engine/rules"))
POLL_INTERVAL = float(os.getenv("POLL_INTERVAL", "1.0"))
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "mock").lower()
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://host.docker.internal:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2:3b")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
ANTHROPIC_MODEL = os.getenv("ANTHROPIC_MODEL", "")
CORS_ORIGINS = [item.strip() for item in os.getenv("CORS_ORIGINS", "http://localhost:3000").split(",") if item.strip()]
DEMO_MODE = os.getenv("DEMO_MODE", "true").lower() in {"1", "true", "yes", "on"}
