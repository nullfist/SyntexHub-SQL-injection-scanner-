"""
Rate Limiting module for professional and ethical scanning.
"""
import time
import random

class RateLimiter:
    def __init__(self, requests_per_second: float):
        self.requests_per_second = requests_per_second
        self.last_request_time = 0.0
        self.min_interval = 1.0 / requests_per_second if requests_per_second > 0 else 0

    def wait(self):
        """
        Pauses execution to respect the configured rate limit.
        Adds a slight randomization (jitter) to appear more natural and avoid strict WAF rules.
        """
        if self.requests_per_second <= 0:
            return  # Unlimited

        current_time = time.time()
        time_since_last = current_time - self.last_request_time
        
        if time_since_last < self.min_interval:
            sleep_time = self.min_interval - time_since_last
            # Add small random jitter (up to 20% of sleep time)
            jitter = sleep_time * 0.2 * random.random()
            time.sleep(sleep_time + jitter)
            
        self.last_request_time = time.time()
