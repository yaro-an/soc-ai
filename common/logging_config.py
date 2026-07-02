"""Consistent logging configuration for all services."""
import logging
import os


def configure_logging(service: str) -> None:
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format=f"%(asctime)s | {service} | %(levelname)s | %(message)s",
    )
