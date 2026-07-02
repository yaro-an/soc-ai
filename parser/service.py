"""Watch a log directory and persist normalized events."""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import signal
import threading
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from common.config import DB_PATH, LOG_DIR
from common.database import db_session, init_db
from common.logging_config import configure_logging
from parser.parsers import parse_line, parse_windows_xml

LOGGER = logging.getLogger(__name__)


def event_hash(event: dict) -> str:
    stable = "|".join(
        [
            str(event.get("timestamp", "")),
            str(event.get("source_type", "")),
            str(event.get("source_ip", "")),
            str(event.get("action", "")),
            str(event.get("raw_log", "")),
        ]
    )
    return hashlib.sha256(stable.encode("utf-8", errors="replace")).hexdigest()


def insert_event(event: dict) -> bool:
    """Insert an event, returning False when it was already ingested."""
    with db_session(DB_PATH) as conn:
        cursor = conn.execute(
            """
            INSERT OR IGNORE INTO events
            (event_hash, timestamp, source_ip, user, action, raw_log, source_type, metadata_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_hash(event),
                event["timestamp"],
                event.get("source_ip"),
                event.get("user"),
                event["action"],
                event["raw_log"],
                event["source_type"],
                json.dumps(event.get("metadata", {}), ensure_ascii=False),
            ),
        )
        inserted = cursor.rowcount == 1
    if inserted:
        LOGGER.info("Event ingested: %s / %s", event["source_type"], event["action"])
    return inserted


class LogIngestor:
    """Track file offsets and ingest newly appended lines."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.offsets: dict[Path, int] = {}
        self.lock = threading.Lock()

    @staticmethod
    def source_hint(path: Path) -> str:
        name = path.name.lower()
        if path.suffix.lower() == ".json" or name.endswith(".jsonl"):
            return "json"
        if "auth" in name or "ssh" in name:
            return "ssh"
        if "access" in name or "apache" in name or "nginx" in name:
            return "web"
        return "auto"

    def ingest_file(self, path: Path) -> int:
        if not path.is_file() or path.name.startswith("."):
            return 0
        with self.lock:
            if path.suffix.lower() == ".xml":
                events = parse_windows_xml(path.read_text(encoding="utf-8", errors="replace"))
                return sum(insert_event(event) for event in events)

            current_size = path.stat().st_size
            offset = self.offsets.get(path, 0)
            if current_size < offset:
                offset = 0
            count = 0
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                handle.seek(offset)
                for line in handle:
                    if not line.strip():
                        continue
                    event = parse_line(line, self.source_hint(path))
                    if event and insert_event(event):
                        count += 1
                self.offsets[path] = handle.tell()
            return count

    def initial_scan(self) -> int:
        self.directory.mkdir(parents=True, exist_ok=True)
        return sum(self.ingest_file(path) for path in sorted(self.directory.glob("*")))


class Handler(FileSystemEventHandler):
    def __init__(self, ingestor: LogIngestor) -> None:
        self.ingestor = ingestor

    def on_created(self, event) -> None:  # noqa: ANN001
        if not event.is_directory:
            self.ingestor.ingest_file(Path(event.src_path))

    def on_modified(self, event) -> None:  # noqa: ANN001
        if not event.is_directory:
            self.ingestor.ingest_file(Path(event.src_path))


def main() -> None:
    parser = argparse.ArgumentParser(description="SOC-AI log parser")
    parser.add_argument("--once", action="store_true", help="Ingest existing files and exit")
    args = parser.parse_args()

    configure_logging("parser")
    init_db(DB_PATH)
    ingestor = LogIngestor(LOG_DIR)
    count = ingestor.initial_scan()
    LOGGER.info("Initial scan complete: %s new events", count)
    if args.once:
        return

    observer = Observer()
    observer.schedule(Handler(ingestor), str(LOG_DIR), recursive=False)
    observer.start()
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    LOGGER.info("Watching %s", LOG_DIR)
    try:
        while not stop.wait(1):
            pass
    finally:
        observer.stop()
        observer.join(timeout=5)


if __name__ == "__main__":
    main()
