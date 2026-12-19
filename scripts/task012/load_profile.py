"""Small reproducible, dependency-light event-load runner for Task 012."""

from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import subprocess
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import func, select, text

from scripts.task012.common import (
    Session, close_clients, create_active_test_policy, database_snapshot, event_payload, post_json, producer_headers,
    redis_client, wait_for,
)
from scripts.task012.safety import validate_task012_run_configuration
from src.db.models import OutboxRecord, ProcessingReceipt
from src.policies.templates import policy_templates


def percentile(samples: list[float], percentage: float) -> float | None:
    if not samples:
        return None
    ordered = sorted(samples)
    return ordered[max(0, math.ceil(percentage / 100 * len(ordered)) - 1)]


class QueueMonitor:
    """Low-frequency sampled queue/connection peaks scoped to one load run."""

    def __init__(self, tenant: str):
        self.tenant = tenant
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run, name="task012-queue-monitor", daemon=True)
        self.samples: list[dict] = []
        self.sample_errors = 0

    def start(self):
        self.thread.start()

    def stop(self) -> dict:
        self.stop_event.set()
        self.thread.join(timeout=5)
        return {
            "sample_interval_seconds": 0.5,
            "sample_count": len(self.samples),
            "sample_errors": self.sample_errors,
            "peak_outbox_pending": max((item["outbox_pending"] for item in self.samples), default=0),
            "peak_outbox_claimed": max((item["outbox_claimed"] for item in self.samples), default=0),
            "peak_outbox_oldest_age_seconds": max((item["oldest_age"] or 0 for item in self.samples), default=0),
            "peak_consumer_pending_entries": max((item["consumer_pending"] for item in self.samples), default=0),
            "peak_postgres_connections": max((item["connections"] for item in self.samples), default=0),
        }

    def _run(self):
        while not self.stop_event.is_set():
            try:
                with Session() as db:
                    filters = [OutboxRecord.event_id.like(f"{self.tenant.replace('-tenant','')}%")]
                    pending = db.scalar(select(func.count()).select_from(OutboxRecord).where(
                        *filters, OutboxRecord.status == "pending"
                    )) or 0
                    claimed = db.scalar(select(func.count()).select_from(OutboxRecord).where(
                        *filters, OutboxRecord.status == "claimed"
                    )) or 0
                    oldest = db.scalar(select(func.min(OutboxRecord.created_at)).where(
                        *filters, OutboxRecord.status == "pending"
                    ))
                    connections = db.scalar(text(
                        "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()"
                    )) or 0
                    oldest_age = max(0, (time.time() - oldest.timestamp())) if oldest else None
                try:
                    consumer_pending = redis_client.xpending(
                        "sentinelx:voice-events", "sentinelx-policy-evaluators"
                    ).get("pending", 0)
                except Exception:
                    consumer_pending = 0
                self.samples.append({"outbox_pending": pending, "outbox_claimed": claimed,
                                     "oldest_age": oldest_age,
                                     "consumer_pending": consumer_pending, "connections": connections})
            except Exception:
                self.sample_errors += 1
            self.stop_event.wait(0.5)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("baseline", "burst", "sustained", "duplicate"), required=True)
    parser.add_argument("--calls-per-day", type=int, default=100_000)
    parser.add_argument("--segments-per-call", type=int, required=True,
                        help="explicit synthetic assumption; no production average is configured")
    parser.add_argument("--duration-seconds", type=float, default=15)
    parser.add_argument("--users", type=int, default=8)
    parser.add_argument("--burst-multiplier", type=float, default=5)
    parser.add_argument("--payload-bytes", type=int, default=512)
    parser.add_argument("--output")
    args = parser.parse_args()
    validate_task012_run_configuration(
        os.getenv("TASK012_API_URL", "http://127.0.0.1:58000"),
        os.getenv("TASK012_REDIS_URL", "redis://localhost:56379/15"),
    )
    if min(args.calls_per_day, args.segments_per_call, args.users, args.payload_bytes) <= 0:
        parser.error("calls, segments, users, and payload size must be positive")
    if args.duration_seconds <= 0 or args.burst_multiplier < 1:
        parser.error("duration must be positive and burst multiplier at least one")

    multiplier = args.burst_multiplier if args.profile == "burst" else 1.0
    base_rate = args.calls_per_day * args.segments_per_call / 86_400
    target_rate = base_rate * multiplier
    count = max(1, math.ceil(target_rate * args.duration_seconds))
    if args.profile == "duplicate":
        count = max(1, math.ceil(base_rate * args.duration_seconds))
    run_tag = f"t012load{uuid.uuid4().hex[:8]}"
    tenant = f"{run_tag}-tenant"
    event_headers = producer_headers(tenant, "task012-agent", name="Task 012 load producer")
    policy_id = f"{run_tag}-policy"
    create_active_test_policy(
        tenant_id=tenant,
        policy_id=policy_id,
        owner_id="task012-load-operator",
        approved_by="task012-load-reviewer",
        approval_reference=f"{run_tag}-approval",
        draft=policy_templates()[0],
    )
    text_value = "x" * args.payload_bytes
    bodies = [
        event_payload(
            f"{run_tag}-{index}", tenant,
            f"{run_tag}-call-{index // args.segments_per_call}",
            index % args.segments_per_call,
            text_value,
        )
        for index in range(count)
    ]
    latencies: list[float] = []
    statuses: list[int] = []
    accepted = duplicates = rejected = 0
    lock = threading.Lock()
    queue_monitor = QueueMonitor(tenant)
    queue_monitor.start()
    started = time.monotonic()

    def submit(index: int):
        nonlocal accepted, duplicates, rejected
        target_time = started + index / target_rate
        delay = target_time - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        attempts = 2 if args.profile == "duplicate" else 1
        results = []
        for _ in range(attempts):
            results.append(post_json("/api/v1/events", bodies[index], headers=event_headers))
        with lock:
            for status, response, latency in results:
                latencies.append(latency)
                statuses.append(status)
                if status == 202 and isinstance(response, dict) and response.get("status") == "accepted":
                    accepted += 1
                elif status == 202 and isinstance(response, dict) and response.get("status") == "duplicate":
                    duplicates += 1
                else:
                    rejected += 1

    def worker(index: int):
        submit(index)

    with ThreadPoolExecutor(max_workers=args.users) as pool:
        list(pool.map(worker, range(count)))
    workload_elapsed = time.monotonic() - started

    event_ids = [body["event_id"] for body in bodies]
    drain_started = time.monotonic()
    wait_for(lambda: _drained(event_ids), timeout=90, description="outbox publication and consumer receipts")
    drain_seconds = time.monotonic() - drain_started
    redelivered = 0
    if args.profile == "duplicate":
        entries = redis_client.xrange("sentinelx:voice-events", min="-", max="+")
        by_event = {fields.get("event_id"): fields for _mid, fields in entries if fields.get("event_id") in set(event_ids)}
        assert set(by_event) == set(event_ids), "some canonical events are missing from Redis stream"
        for event_id in event_ids:
            redis_client.xadd("sentinelx:voice-events", by_event[event_id])
            redelivered += 1
        wait_for(lambda: _duplicate_receipts(event_ids), timeout=60, description="consumer duplicate deliveries")

    drain_seconds = time.monotonic() - drain_started
    queue_peaks = queue_monitor.stop()

    snapshot = database_snapshot(f"{run_tag}-tenant")
    cpu_memory = _docker_stats()
    result = {
        "profile": args.profile,
        "assumptions": {
            "calls_per_day": args.calls_per_day,
            "segments_per_call": args.segments_per_call,
            "event_rate_target_per_second": target_rate,
            "duration_seconds_requested": args.duration_seconds,
            "duration_seconds_actual_arrival": workload_elapsed,
            "burst_multiplier": multiplier,
            "payload_text_bytes": args.payload_bytes,
            "virtual_users": args.users,
            "segments_per_call_is_synthetic_not_a_production_average": True,
        },
        "measured": {
            "events_submitted": count,
            "http_attempts": len(statuses),
            "accepted_requests": accepted,
            "duplicate_responses": duplicates,
            "rejected_requests": rejected,
            "request_throughput_per_second": len(statuses) / workload_elapsed,
            "accepted_unique_events_per_second": count / workload_elapsed,
            "end_to_end_processed_events_per_second": count / (workload_elapsed + drain_seconds),
            "post_arrival_drain_seconds": drain_seconds,
            "http_latency_ms": {
                "p50": percentile(latencies, 50), "p95": percentile(latencies, 95),
                "p99": percentile(latencies, 99), "mean": statistics.fmean(latencies),
            },
            "redis_duplicate_deliveries_injected": redelivered,
            "queue_database_snapshot": snapshot,
            "queue_and_connection_peaks_during_load": queue_peaks,
            "container_cpu_memory": cpu_memory,
        },
    }
    rendered = json.dumps(result, indent=2)
    print(rendered)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as output:
            output.write(rendered + "\n")
    close_clients()


def _drained(event_ids: list[str]) -> bool:
    with Session() as db:
        receipt_count = db.scalar(select(func.count()).select_from(ProcessingReceipt).where(
            ProcessingReceipt.event_id.in_(event_ids)
        ))
        published_count = db.scalar(select(func.count()).select_from(OutboxRecord).where(
            OutboxRecord.event_id.in_(event_ids), OutboxRecord.status == "published"
        ))
    return receipt_count == published_count == len(event_ids)


def _duplicate_receipts(event_ids: list[str]) -> bool:
    with Session() as db:
        return db.scalar(select(func.count()).select_from(ProcessingReceipt).where(
            ProcessingReceipt.event_id.in_(event_ids), ProcessingReceipt.attempt_count >= 2
        )) == len(event_ids)


def _docker_stats() -> list[dict[str, str]] | None:
    project = os.getenv("TASK012_COMPOSE_PROJECT", "sentinelx-task012")
    try:
        ids = subprocess.check_output(
            ["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={project}"],
            text=True, timeout=5,
        ).split()
        if not ids:
            return []
        output = subprocess.check_output(
            ["docker", "stats", "--no-stream", "--format", "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}", *ids],
            text=True, timeout=10,
        )
        return [dict(zip(("container", "cpu", "memory"), line.split("|")))
                for line in output.splitlines() if line]
    except (OSError, subprocess.SubprocessError):
        return None


if __name__ == "__main__":
    main()
