"""Run parser, engine and triage once without Docker for local validation."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default="./socai-demo.db")
    parser.add_argument("--logs", default="./logs")
    args = parser.parse_args()

    db = str(Path(args.db).resolve())
    logs = str(Path(args.logs).resolve())
    rules = str((Path(__file__).parents[1] / "engine" / "rules").resolve())
    os.environ["DB_PATH"] = db
    os.environ["LOG_DIR"] = logs
    os.environ["RULES_DIR"] = rules
    os.environ.setdefault("LLM_PROVIDER", "mock")

    # Imports happen after environment setup because service configuration is loaded at import time.
    from common.database import connect, init_db  # noqa: PLC0415
    from engine.service import run_once as engine_once  # noqa: PLC0415
    from llm_agent.service import run_once as triage_once  # noqa: PLC0415
    from parser.service import LogIngestor  # noqa: PLC0415

    init_db(db)
    ingested = LogIngestor(Path(logs)).initial_scan()
    processed, alerts = engine_once()
    triaged = triage_once()
    with connect(db) as conn:
        totals = {
            "events": conn.execute("SELECT COUNT(*) FROM events").fetchone()[0],
            "alerts": conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
        }
    print({"ingested": ingested, "processed": processed, "alerts_created": alerts, "triaged": triaged, **totals})


if __name__ == "__main__":
    main()
