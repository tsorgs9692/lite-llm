"""Small process-local sliding-window RPM guardrails.

Google quota values vary by project and model. These limits are conservative
application pacing defaults, not a claim about Google's assigned quota.
"""
from __future__ import annotations

import math
import threading
import time
from collections import defaultdict, deque

class SlidingWindowRPM:
    def __init__(self):
        self._lock = threading.Lock()
        self._windows = defaultdict(deque)

    def acquire(self, scope: str, model: str, rpm: int) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - 60.0
        key = (str(scope), model)
        with self._lock:
            window = self._windows[key]
            while window and window[0] <= cutoff:
                window.popleft()
            if len(window) >= rpm:
                return False, max(1, math.ceil(60.0 - (now - window[0])))
            window.append(now)
            return True, 0

GEMINI_RPM_GATE = SlidingWindowRPM()
