"""In-memory job store for slow media (video, audio).

Holds only the response JSON, never the content. A finished job lives for
`ttl` seconds, then disappears. The store is bounded: it refuses new work
rather than growing without limit.
"""

from __future__ import annotations

import secrets
import time
from collections import OrderedDict
from dataclasses import dataclass


@dataclass
class Job:
    status: str = "pending"  # pending, done or error
    result: dict | None = None
    finished_at: float = 0.0


class JobStore:
    def __init__(self, ttl: float = 600.0, max_jobs: int = 1000, max_pending: int = 8, clock=time.monotonic):
        self.ttl, self.max_jobs, self.max_pending, self._clock = ttl, max_jobs, max_pending, clock
        self._jobs: OrderedDict[str, Job] = OrderedDict()

    def _purge(self) -> None:
        now = self._clock()
        for job_id in [i for i, j in self._jobs.items() if j.status != "pending" and now - j.finished_at > self.ttl]:
            del self._jobs[job_id]

    @property
    def pending(self) -> int:
        return sum(1 for j in self._jobs.values() if j.status == "pending")

    def create(self) -> str | None:
        """A new job id, or None when too much work is already waiting."""
        self._purge()
        if self.pending >= self.max_pending:
            return None
        while len(self._jobs) >= self.max_jobs:
            oldest_done = next((i for i, j in self._jobs.items() if j.status != "pending"), None)
            if oldest_done is None:
                return None
            del self._jobs[oldest_done]
        job_id = secrets.token_hex(16)
        self._jobs[job_id] = Job()
        return job_id

    def finish(self, job_id: str, result: dict) -> None:
        job = self._jobs.get(job_id)
        if job is not None:
            job.status = "done" if result.get("status") == "done" else "error"
            job.result, job.finished_at = result, self._clock()

    def get(self, job_id: str) -> dict | None:
        self._purge()
        job = self._jobs.get(job_id)
        if job is None:
            return None
        return {"status": "pending"} if job.status == "pending" else job.result

    def __len__(self) -> int:
        return len(self._jobs)
