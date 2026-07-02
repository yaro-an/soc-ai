"""Continuously process unhandled events through the detection rules."""
from __future__ import annotations

import argparse
import json
import logging
import signal
import threading

from common.config import DB_PATH, POLL_INTERVAL, RULES_DIR
from common.database import db_session, init_db
from common.logging_config import configure_logging
from engine.rule_engine import load_rules, process_event

LOGGER = logging.getLogger(__name__)


def run_once() -> tuple[int, int]:
    rules = load_rules(RULES_DIR)
    processed = 0
    alerts = 0
    with db_session(DB_PATH) as conn:
        rows = conn.execute("SELECT * FROM events WHERE processed = 0 ORDER BY id ASC LIMIT 500").fetchall()
        for row in rows:
            event = dict(row)
            event["metadata"] = json.loads(event.pop("metadata_json") or "{}")
            alerts += process_event(conn, event, rules)
            processed += 1
    return processed, alerts


def main() -> None:
    parser = argparse.ArgumentParser(description="SOC-AI detection engine")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    configure_logging("engine")
    init_db(DB_PATH)
    LOGGER.info("Loaded %s detection rules", len(load_rules(RULES_DIR)))
    if args.once:
        processed, alerts = run_once()
        LOGGER.info("Processed=%s alerts=%s", processed, alerts)
        return
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    while not stop.is_set():
        try:
            processed, alerts = run_once()
            if processed:
                LOGGER.info("Processed %s events, created %s alerts", processed, alerts)
        except Exception:
            LOGGER.exception("Detection cycle failed")
        stop.wait(POLL_INTERVAL)


if __name__ == "__main__":
    main()
