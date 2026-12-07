"""Run bounded recovery ticks without blocking the API event loop."""

import asyncio
import logging
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


class RecoveryLoop:
    def __init__(self, tick, *, interval=15):
        self.tick = tick
        self.interval = interval
        self.state = {"status": "starting"}
        self._notify = None

    def notify(self):
        """Wake the existing bounded worker after a durable receipt commits."""
        notify = self._notify
        if notify is not None:
            notify()

    @asynccontextmanager
    async def running(self):
        stop = asyncio.Event()
        ready = asyncio.Event()
        loop = asyncio.get_running_loop()
        self._notify = lambda: loop.call_soon_threadsafe(ready.set)

        async def run():
            while not stop.is_set():
                ready.clear()
                try:
                    counts = await asyncio.to_thread(self.tick)
                    self.state = {
                        "status": counts.get("status", "ok"),
                        "last_check": datetime.now(timezone.utc).isoformat(),
                        **counts,
                    }
                    if counts.get("cortex_reviewed", 0):
                        logger.info("Recovery tick finished: %s", counts)
                except Exception as exc:
                    self.state = {"status": "degraded", "error_type": type(exc).__name__}
                    logger.warning("Recovery tick failed: %s", type(exc).__name__)

                if not stop.is_set() and self.state.get("drain"):
                    # Yield between units even when the durable queue is continuously ready.
                    await asyncio.sleep(0)
                    continue
                try:
                    await asyncio.wait_for(ready.wait(), timeout=self.interval)
                except TimeoutError:
                    continue

        worker = asyncio.create_task(run(), name="athenasec-recovery")
        try:
            yield
        finally:
            self._notify = None
            stop.set()
            ready.set()
            await worker


def process_wazuh_recovery_batch(receipts, *, bucket, receive):
    """Drain separate ingest-lock buckets concurrently, preserving order in each."""
    groups = {}
    for (payload,) in receipts:
        groups.setdefault(bucket(payload), []).append(payload)

    def process_group(payloads):
        attempted = failed = 0
        for payload in payloads:
            try:
                if receive(payload, automatic=True) is not None:
                    attempted += 1
            except Exception as exc:
                failed += 1
                logger.warning("Wazuh delivery recovery failed: %s", type(exc).__name__)
        return attempted, failed

    if not groups:
        return 0, 0
    if len(groups) == 1:
        return process_group(next(iter(groups.values())))

    # Keep two of the four shared ingest slots available to other callers.
    with ThreadPoolExecutor(max_workers=2, thread_name_prefix="wazuh-delivery") as executor:
        attempted, failed = zip(*executor.map(process_group, groups.values()))
    return sum(attempted), sum(failed)
