"""Poll untriaged alerts and enrich them with a validated JSON analysis."""
from __future__ import annotations

import argparse
import json
import logging
import signal
import threading

from common.config import DB_PATH, POLL_INTERVAL
from common.database import db_session, init_db
from common.logging_config import configure_logging
from llm_agent.triage import triage_alert

LOGGER = logging.getLogger(__name__)


def run_once() -> int:
    count = 0
    with db_session(DB_PATH) as conn:
        rows = conn.execute(
            """
            SELECT a.*, e.timestamp, e.source_ip, e.user, e.action, e.raw_log,
                   e.source_type, e.metadata_json
            FROM alerts a JOIN events e ON e.id = a.event_id
            WHERE a.triaged = 0 ORDER BY a.id ASC LIMIT 100
            """
        ).fetchall()
        for row in rows:
            data = dict(row)
            event = {
                "timestamp": data["timestamp"],
                "source_ip": data["source_ip"],
                "user": data["user"],
                "action": data["action"],
                "raw_log": data["raw_log"],
                "source_type": data["source_type"],
                "metadata": json.loads(data["metadata_json"] or "{}"),
            }
            alert = {key: data[key] for key in ("id", "rule_id", "rule_title", "rule_severity")}
            result = triage_alert(alert, event)
            conn.execute(
                "UPDATE alerts SET triage_json = ?, triaged = 1, status = 'triaged' WHERE id = ?",
                (result.model_dump_json(), alert["id"]),
            )
            count += 1
    return count


def main() -> None:
    parser = argparse.ArgumentParser(description="SOC-AI LLM triage agent")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    configure_logging("llm-agent")
    init_db(DB_PATH)
    if args.once:
        LOGGER.info("Triaged %s alerts", run_once())
        return
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    while not stop.is_set():
        try:
            count = run_once()
            if count:
                LOGGER.info("Triaged %s alerts", count)
        except Exception:
            LOGGER.exception("Triage cycle failed")
        stop.wait(POLL_INTERVAL)


if __name__ == "__main__":
    main()
