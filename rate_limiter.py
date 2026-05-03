"""
Rate Limiter for DoS protection

Uses sliding window algorithm to limit messages per client.
"""

import time
from collections import defaultdict
from threading import Lock
from typing import Tuple


class RateLimiter:
    """
    Token bucket rate limiter
    
    Limits the rate of operations per client to prevent DoS attacks.
    """
    
    def __init__(self, max_requests: int = 10, window_seconds: float = 1.0):
        """
        Initialize rate limiter
        
        Args:
            max_requests: Maximum requests allowed in the time window
            window_seconds: Time window in seconds
        """
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._requests = defaultdict(list)  # client_id -> [timestamps]
        self._lock = Lock()
        self._blocked_until = {}  # client_id -> unblock_time
        self._violation_count = {}  # client_id -> violation count
    
    def is_allowed(self, client_id: str) -> Tuple[bool, str]:
        """
        Check if a client is allowed to make a request
        
        Args:
            client_id: Unique identifier for the client
            
        Returns:
            (allowed, reason) - True if allowed, False with reason if blocked
        """
        now = time.time()
        
        with self._lock:
            # Check if client is temporarily blocked
            if client_id in self._blocked_until:
                if now < self._blocked_until[client_id]:
                    remaining = int(self._blocked_until[client_id] - now)
                    return False, f"Blocked for {remaining}s (rate limit exceeded)"
                else:
                    del self._blocked_until[client_id]
            
            # Clean old timestamps outside the window
            cutoff = now - self.window_seconds
            self._requests[client_id] = [
                ts for ts in self._requests[client_id] if ts > cutoff
            ]
            
            # Check if limit exceeded
            if len(self._requests[client_id]) >= self.max_requests:
                # Increment violation count
                self._violation_count[client_id] = self._violation_count.get(client_id, 0) + 1
                violations = self._violation_count[client_id]
                
                # Progressive blocking: 5s, 30s, 60s, 300s...
                block_times = [5, 30, 60, 300, 600]
                block_duration = block_times[min(violations - 1, len(block_times) - 1)]
                
                self._blocked_until[client_id] = now + block_duration
                
                return False, f"Rate limit exceeded ({self.max_requests} msg/{self.window_seconds}s). Blocked for {block_duration}s"
            
            # Allow and record timestamp
            self._requests[client_id].append(now)
            return True, ""
    
    def reset(self, client_id: str):
        """Reset rate limit state for a client"""
        with self._lock:
            if client_id in self._requests:
                del self._requests[client_id]
            if client_id in self._blocked_until:
                del self._blocked_until[client_id]
            if client_id in self._violation_count:
                del self._violation_count[client_id]
    
    def get_stats(self, client_id: str) -> dict:
        """Get rate limit stats for a client"""
        now = time.time()
        
        with self._lock:
            cutoff = now - self.window_seconds
            recent = [ts for ts in self._requests.get(client_id, []) if ts > cutoff]
            
            return {
                "requests_in_window": len(recent),
                "max_requests": self.max_requests,
                "violations": self._violation_count.get(client_id, 0),
                "blocked": client_id in self._blocked_until and now < self._blocked_until.get(client_id, 0)
            }
