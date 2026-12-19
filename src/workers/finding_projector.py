"""Project durable policy outcomes into findings and case history."""

from __future__ import annotations

import logging
import signal
import threading

from src.db.session import SessionLocal, engine
from src.db.runtime_preflight import preflight_runtime_database
from src.findings.service import project_pending_batch

logger = logging.getLogger(__name__)
POLL_SECONDS = 1.0
BATCH_SIZE = 25


def run_worker(
    stop_event: threading.Event | None = None,
    *,
    session_factory=SessionLocal,
) -> None:
    stop_event = stop_event or threading.Event()
    while not stop_event.is_set():
        try:
            completed, failed = project_pending_batch(
                session_factory=session_factory,
                batch_size=BATCH_SIZE,
            )
            if failed:
                logger.error(
                    "Finding projection batch had failures",
                    extra={"jobs_completed": completed, "jobs_failed": failed},
                )
            if completed == 0 and failed == 0:
                stop_event.wait(POLL_SECONDS)
        except Exception:
            logger.exception("Finding projection poll failed")
            stop_event.wait(POLL_SECONDS)


def main() -> None:
    preflight_runtime_database()
    logging.basicConfig(level=logging.INFO)
    stop_event = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_args: stop_event.set())
    signal.signal(signal.SIGINT, lambda *_args: stop_event.set())
    try:
        run_worker(stop_event)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
