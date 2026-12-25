"""Standalone background worker process for OUTSIGHT (`python -m surfaceshift.worker`)."""

from __future__ import annotations

import logging
import os
import signal
import socket
import threading

from surfaceshift.config import get_settings
from surfaceshift.db.base import get_session_factory, init_db_runtime
from surfaceshift.engine.job_worker import claim_next_job, execute_job, recover_interrupted_jobs
from surfaceshift.engine.scheduler import dispatch_due_schedules
from surfaceshift.logging_config import configure_logging

logger = logging.getLogger("surfaceshift.worker")


def run_worker(*, poll_interval_seconds: float = 2.0, global_concurrency: int = 2) -> None:
    settings = get_settings()
    configure_logging(level=settings.log_level, log_format=settings.log_format)
    init_db_runtime(settings)
    session_factory = get_session_factory()
    worker_id = f"{socket.gethostname()}:{os.getpid()}"
    stop_event = threading.Event()

    def _handle_stop(signum: int, _frame: object) -> None:
        logger.info("Worker received shutdown signal", extra={"signal": signum, "worker_id": worker_id})
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_stop)

    with session_factory() as db:
        recovered = recover_interrupted_jobs(db)
        if recovered:
            logger.info("Recovered interrupted jobs on startup", extra={"recovered": recovered})

    logger.info("OUTSIGHT background worker started", extra={"worker_id": worker_id})
    while not stop_event.is_set():
        with session_factory() as db:
            dispatch_due_schedules(db)
            job = claim_next_job(db, worker_id=worker_id, global_concurrency=global_concurrency)
            if job is not None:
                logger.info("Claimed background job", extra={"job_id": job.id, "job_type": job.job_type})
                execute_job(db, job, settings)
                continue
        stop_event.wait(poll_interval_seconds)

    logger.info("OUTSIGHT background worker exited cleanly", extra={"worker_id": worker_id})


if __name__ == "__main__":
    run_worker()
