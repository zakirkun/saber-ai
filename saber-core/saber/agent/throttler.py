"""AdaptiveThrottler — Stealth and WAF-aware execution control."""

from __future__ import annotations
import asyncio
import time
from collections import defaultdict
from typing import Dict

class AdaptiveThrottler:
    """Manages execution rates per host to avoid WAF/Rate-limiting."""
    
    def __init__(self):
        self.host_concurrency = defaultdict(lambda: 5)
        self.host_delays = defaultdict(lambda: 0.2) # Initial delay in seconds
        self.active_requests = defaultdict(int)
        self.locks: Dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self.last_request_time = defaultdict(float)

    async def acquire(self, host: str):
        """Wait for slot to execute on host."""
        async with self.locks[host]:
            while self.active_requests[host] >= self.host_concurrency[host]:
                await asyncio.sleep(0.1)
            
            # Ensure minimum delay between requests
            now = time.monotonic()
            elapsed = now - self.last_request_time[host]
            if elapsed < self.host_delays[host]:
                await asyncio.sleep(self.host_delays[host] - elapsed)
            
            self.active_requests[host] += 1
            self.last_request_time[host] = time.monotonic()

    def release(self, host: str, status_code: int = 200, response_time: float = 0.5):
        """Release slot and adjust limits based on response."""
        self.active_requests[host] = max(0, self.active_requests[host] - 1)
        
        # Adaptive Logic
        if status_code == 429: # Too Many Requests
            self.host_concurrency[host] = 1
            self.host_delays[host] = min(10.0, self.host_delays[host] * 2)
        elif status_code == 403: # Potential WAF block
            self.host_concurrency[host] = max(1, self.host_concurrency[host] - 1)
            self.host_delays[host] = min(5.0, self.host_delays[host] + 0.5)
        elif response_time > 5.0: # Server struggling
            self.host_concurrency[host] = max(1, self.host_concurrency[host] - 1)
        elif status_code == 200 and response_time < 1.0:
            # Gradually speed up if healthy
            if self.host_concurrency[host] < 10:
                self.host_concurrency[host] += 0.1 # Slow linear increase
            self.host_delays[host] = max(0.05, self.host_delays[host] * 0.95)
