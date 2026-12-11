#!/usr/bin/env python3
"""Crash test: no webhook the relay answered 200 is ever lost.

Starts the relay binary and a receiver, sends signed webhooks concurrently,
and kills the relay with SIGKILL at random moments, while webhooks are being
ingested and while deliveries are in flight or waiting to be retried. The
loader behaves like a provider: a request that got no 200 (refused, reset,
5xx) is sent again until it does.

Pass when, after the last restart:
- every event answered 200 reaches the receiver with a valid Standard Webhooks
  signature (duplicates are allowed: delivery is at least once);
- a resend of the same webhook maps to the same event (deduplication holds
  across crashes);
- the database has exactly one row per webhook, all DELIVERED, and passes
  PRAGMA integrity_check.

SIGKILL tests the process dying, not the machine: what the OS has accepted
survives. Power loss additionally relies on synchronous=FULL and the disk
honouring fsync, which a process-level test cannot show.

Python 3.9+, standard library only. Example:

    cargo build --release -p server
    python3 scripts/durability.py --binary target/release/server
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
import random
import shutil
import signal
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROVIDER = "chaos"
PROVIDER_SECRET = "chaos-provider-secret"
RELAY_SECRET_BYTES = b"durability-test-relay-secret-32b"
RELAY_SECRET = "whsec_" + base64.b64encode(RELAY_SECRET_BYTES).decode()
ADMIN_TOKEN = "durability-admin-token-0123456789abcdef"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def log(message: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {message}", flush=True)


# ---- receiver -----------------------------------------------------------------


class QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # The relay is killed mid-request on purpose; resets are expected.
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)


class Receiver:
    """Verifies each delivery's signature, then accepts or fails it at random."""

    def __init__(self, fail_rate: float, delay_ms: int):
        self.fail_rate = fail_rate
        self.delay_ms = delay_ms
        self.lock = threading.Lock()
        self.delivered: dict[str, int] = {}  # webhook-id -> times accepted
        self.refused = 0
        self.bad_signatures: list[str] = []
        self.server = QuietServer(("127.0.0.1", free_port()), self._handler())
        self.port = self.server.server_address[1]

    def _handler(self):
        receiver = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):  # quiet
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("content-length", "0")))
                msg_id = self.headers.get("webhook-id", "")
                timestamp = self.headers.get("webhook-timestamp", "")
                signed = f"{msg_id}.{timestamp}.".encode() + body
                expected = base64.b64encode(
                    hmac.new(RELAY_SECRET_BYTES, signed, hashlib.sha256).digest()
                ).decode()
                offered = [
                    part.split(",", 1)[1]
                    for part in self.headers.get("webhook-signature", "").split()
                    if part.startswith("v1,")
                ]
                if not any(hmac.compare_digest(expected, sig) for sig in offered):
                    with receiver.lock:
                        receiver.bad_signatures.append(msg_id)
                    self._reply(401)
                    return
                if receiver.delay_ms:
                    time.sleep(random.uniform(0, receiver.delay_ms) / 1000)
                if random.random() < receiver.fail_rate:
                    with receiver.lock:
                        receiver.refused += 1
                    self._reply(503)
                    return
                with receiver.lock:
                    receiver.delivered[msg_id] = receiver.delivered.get(msg_id, 0) + 1
                self._reply(200)

            def _reply(self, status: int):
                self.send_response(status)
                self.send_header("content-length", "0")
                self.end_headers()

        return Handler

    def start(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def snapshot(self) -> dict[str, int]:
        with self.lock:
            return dict(self.delivered)


# ---- relay process ------------------------------------------------------------------


class Relay:
    def __init__(self, binary: str, workdir: str, receiver_port: int):
        self.binary = os.path.abspath(binary)
        self.workdir = workdir
        self.db_path = os.path.join(workdir, "airlock.db")
        self.public_port = free_port()
        self.admin_port = free_port()
        self.log_file = open(os.path.join(workdir, "relay.log"), "ab")
        self.process: subprocess.Popen | None = None
        self.env = {
            **os.environ,
            "RUSTNX_ENVIRONMENT": "Production",
            "Server__Port": str(self.public_port),
            "Admin__Port": str(self.admin_port),
            "Relay__DatabasePath": self.db_path,
            "Relay__WebhookSecret": RELAY_SECRET,
            "Relay__DeliveryUrl": f"http://127.0.0.1:{receiver_port}/hook",
            "Admin__Tokens__durability": ADMIN_TOKEN,
            f"Providers__{PROVIDER}__Secret": PROVIDER_SECRET,
            f"Providers__{PROVIDER}__SignatureHeader": "x-signature",
        }

    def start(self):
        self.process = subprocess.Popen(
            [self.binary],
            cwd=self.workdir,
            env=self.env,
            stdout=self.log_file,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(f"relay exited with {self.process.returncode}; see relay.log")
            try:
                conn = http.client.HTTPConnection("127.0.0.1", self.admin_port, timeout=1)
                conn.request("GET", "/health/ready")
                if conn.getresponse().status == 200:
                    return
            except OSError:
                pass
            time.sleep(0.05)
        raise RuntimeError("relay did not become ready within 30s")

    def kill(self):
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGKILL)
            self.process.wait()

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.kill()


# ---- loader -------------------------------------------------------------------------


class Loader:
    """Sends each webhook until it is answered 200, like a provider would."""

    def __init__(self, relay: Relay):
        self.relay = relay
        self.lock = threading.Lock()
        self.accepted: dict[int, str] = {}  # webhook number -> event_id
        self.conflicts: list[tuple[int, str, str]] = []
        self.resends = 0
        self.stored_before_crash = 0  # resends answered "duplicate"
        self.latencies_ms: list[float] = []

    def body(self, number: int) -> bytes:
        return json.dumps(
            {"seq": number, "order_id": f"ORD-{number:06d}", "status": "in_transit"},
            separators=(",", ":"),
        ).encode()

    def send(self, number: int, record_latency: bool = False) -> None:
        body = self.body(number)
        signature = hmac.new(PROVIDER_SECRET.encode(), body, hashlib.sha256).hexdigest()
        tries = 0
        while True:
            tries += 1
            started = time.perf_counter()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", self.relay.public_port, timeout=10)
                conn.request(
                    "POST",
                    f"/webhooks/{PROVIDER}",
                    body=body,
                    headers={"content-type": "application/json", "x-signature": signature},
                )
                response = conn.getresponse()
                payload = response.read()
                conn.close()
                if response.status == 200:
                    answer = json.loads(payload)
                    event_id = answer["event_id"]
                    with self.lock:
                        if tries > 1 and answer.get("duplicate"):
                            self.stored_before_crash += 1
                        previous = self.accepted.setdefault(number, event_id)
                        if previous != event_id:
                            self.conflicts.append((number, previous, event_id))
                        if tries > 1:
                            self.resends += 1
                        if record_latency:
                            self.latencies_ms.append((time.perf_counter() - started) * 1000)
                    return
                if response.status not in (500, 502, 503, 504):
                    raise RuntimeError(f"webhook {number}: unexpected {response.status} {payload!r}")
            except (OSError, http.client.HTTPException):
                pass  # relay down or killed mid-request: resend
            time.sleep(min(0.05 * tries, 0.5))


# ---- checks -------------------------------------------------------------------------


def wait_until_delivered(receiver: Receiver, expected: set[str], timeout_s: float) -> set[str]:
    deadline = time.monotonic() + timeout_s
    missing = expected
    last_report = 0.0
    while time.monotonic() < deadline:
        missing = expected - receiver.snapshot().keys()
        if not missing:
            return missing
        if time.monotonic() - last_report > 5:
            log(f"waiting for {len(missing)} deliveries")
            last_report = time.monotonic()
        time.sleep(0.2)
    return missing


def check_database(db_path: str) -> tuple[list[str], dict[str, int], int]:
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        integrity = [row[0] for row in db.execute("PRAGMA integrity_check")]
        statuses = dict(db.execute("SELECT status, COUNT(*) FROM webhook_events GROUP BY status"))
        rows = db.execute("SELECT COUNT(*) FROM webhook_events").fetchone()[0]
    finally:
        db.close()
    return integrity, statuses, rows


# ---- main ---------------------------------------------------------------------------


def baseline(relay: Relay, count: int, concurrency: int) -> set[str]:
    """Ingest throughput and latency without crashes, for the record."""
    loader = Loader(relay)
    started = time.perf_counter()
    with ThreadPoolExecutor(concurrency) as pool:
        list(pool.map(lambda n: loader.send(1_000_000 + n, record_latency=True), range(count)))
    elapsed = time.perf_counter() - started
    latencies = sorted(loader.latencies_ms)
    p99 = latencies[min(len(latencies) - 1, int(len(latencies) * 0.99))]
    log(
        f"baseline: {count} webhooks in {elapsed:.1f}s = {count / elapsed:.0f}/s "
        f"(concurrency {concurrency}); ingest p50 {statistics.median(latencies):.1f}ms, "
        f"p99 {p99:.1f}ms"
    )
    return set(loader.accepted.values())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--binary", required=True, help="path to the relay server binary")
    parser.add_argument("--events", type=int, default=3000, help="webhooks sent during the crash phase")
    parser.add_argument("--concurrency", type=int, default=32)
    parser.add_argument("--rate", type=float, default=300, help="webhooks per second during the crash phase")
    parser.add_argument("--kills", type=int, default=8, help="SIGKILLs while webhooks are being sent")
    parser.add_argument("--settle-kills", type=int, default=3, help="SIGKILLs after sending, mid-retry")
    parser.add_argument("--fail-rate", type=float, default=0.3, help="share of deliveries the receiver fails with 503")
    parser.add_argument("--receiver-delay-ms", type=int, default=20, help="max random receiver latency")
    parser.add_argument("--baseline", type=int, default=0, help="first measure ingest with this many webhooks, no crashes")
    parser.add_argument("--timeout", type=float, default=300, help="seconds to wait for every delivery")
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--keep", action="store_true", help="keep the work directory")
    args = parser.parse_args()

    seed = args.seed if args.seed is not None else random.randrange(1 << 30)
    random.seed(seed)
    workdir = tempfile.mkdtemp(prefix="airlock-durability-")
    log(f"seed {seed}; work directory {workdir}")

    receiver = Receiver(args.fail_rate, args.receiver_delay_ms)
    receiver.start()
    relay = Relay(args.binary, workdir, receiver.port)
    relay.start()
    failures: list[str] = []
    baseline_ids: set[str] = set()

    try:
        if args.baseline:
            saved = receiver.fail_rate
            receiver.fail_rate = 0
            baseline_ids = baseline(relay, args.baseline, args.concurrency)
            receiver.fail_rate = saved

        # Crash phase: kill while ingesting.
        loader = Loader(relay)
        sending = threading.Event()
        sending.set()
        kills = 0

        def chaos():
            nonlocal kills
            while sending.is_set() and kills < args.kills:
                time.sleep(random.uniform(0.2, 1.5))
                if not sending.is_set():
                    return
                relay.kill()
                kills += 1
                time.sleep(random.uniform(0.05, 0.5))
                relay.start()

        chaos_thread = threading.Thread(target=chaos, daemon=True)
        started = time.perf_counter()
        chaos_thread.start()
        def paced(number: int) -> None:
            # Spread the sends so the SIGKILLs land while webhooks arrive.
            delay = started + number / args.rate - time.perf_counter()
            if delay > 0:
                time.sleep(delay)
            loader.send(number)

        with ThreadPoolExecutor(args.concurrency) as pool:
            list(pool.map(paced, range(args.events)))
        sending.clear()
        chaos_thread.join()
        log(
            f"sent {args.events} webhooks in {time.perf_counter() - started:.1f}s "
            f"with {kills} SIGKILLs; {loader.resends} needed a resend, "
            f"{loader.stored_before_crash} of them already stored (the 200 was lost in the crash)"
        )

        # Settle phase: kill while deliveries are in flight or waiting to retry.
        for _ in range(args.settle_kills):
            time.sleep(random.uniform(0.3, 1.5))
            relay.kill()
            kills += 1
            relay.start()
        log(f"{args.settle_kills} more SIGKILLs during delivery; waiting for every event")

        expected = set(loader.accepted.values()) | baseline_ids
        missing = wait_until_delivered(receiver, expected, args.timeout)
        delivered = receiver.snapshot()
        duplicates = sum(count - 1 for event_id, count in delivered.items() if event_id in expected)

        relay.stop()
        integrity, statuses, rows = check_database(relay.db_path)
        baseline_rows = len(baseline_ids)

        log(
            f"accepted {len(expected)} events; delivered {len(expected) - len(missing)}; "
            f"duplicate deliveries {duplicates}; receiver refused {receiver.refused} attempts"
        )
        log(f"database: {rows} rows {statuses}; integrity {integrity}")

        if len(loader.accepted) != args.events:
            failures.append(f"{args.events - len(loader.accepted)} webhooks never accepted")
        if loader.conflicts:
            failures.append(f"{len(loader.conflicts)} resends got a different event id: {loader.conflicts[:3]}")
        if missing:
            failures.append(f"{len(missing)} accepted events never delivered: {sorted(missing)[:5]}")
        if receiver.bad_signatures:
            failures.append(f"{len(receiver.bad_signatures)} deliveries with a bad signature")
        unexpected = set(delivered) - expected
        if unexpected:
            failures.append(f"{len(unexpected)} deliveries of events never accepted")
        if integrity != ["ok"]:
            failures.append(f"integrity_check: {integrity}")
        if rows != args.events + baseline_rows:
            failures.append(f"database has {rows} rows, expected {args.events + baseline_rows}")
        if statuses.get("DELIVERED", 0) != rows:
            failures.append(f"not every row is DELIVERED: {statuses}")
    finally:
        relay.stop()
        receiver.server.shutdown()

    if failures:
        for failure in failures:
            log(f"FAIL {failure}")
        log(f"kept {workdir} (relay.log, airlock.db); rerun with --seed {seed}")
        return 1
    log("PASS: no accepted webhook was lost")
    if not args.keep:
        shutil.rmtree(workdir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
