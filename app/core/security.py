import time
import socket
import ipaddress
from collections import defaultdict
from typing import Tuple, Optional
from fastapi import Request, Response, HTTPException
from starlette.middleware.base import BaseHTTPMiddleware
from app.core.config import ALLOW_PRIVATE_SCAN, RATE_LIMIT_PER_MINUTE

# Cloud metadata addresses and dangerous link-local networks to block (SSRF Prevention)
BLOCKED_METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "instance-data",
    "metadata.packet.net",
    "169.254.169.250"
}

LINK_LOCAL_NETWORK_V4 = ipaddress.ip_network("169.254.0.0/16")
LINK_LOCAL_NETWORK_V6 = ipaddress.ip_network("fe80::/10")

def validate_target_safety(target_host: str, allow_private: Optional[bool] = None) -> Tuple[bool, str]:
    """
    Validates that a target IP or domain does not attempt Server-Side Request Forgery (SSRF)
    against cloud provider metadata services or unauthorized internal networks.
    
    Returns: (is_safe: bool, resolved_ip: str)
    Raises: ValueError if the target violates security policies.
    """
    if allow_private is None:
        allow_private = ALLOW_PRIVATE_SCAN

    cleaned = target_host.strip().lower()
    # Strip URL schemes and ports
    cleaned = cleaned.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]

    if not cleaned:
        raise ValueError("Invalid target: Hostname or IP address cannot be empty.")

    # Check hostname blacklist
    if cleaned in BLOCKED_METADATA_HOSTS:
        raise ValueError(
            f"SSRF Protection Alert: Target '{cleaned}' is a cloud metadata endpoint and is blocked for security."
        )

    # Resolve IP address
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        try:
            addr_info = socket.getaddrinfo(cleaned, None)
            resolved_ip_str = addr_info[0][4][0]
            ip_obj = ipaddress.ip_address(resolved_ip_str)
        except Exception as e:
            raise ValueError(f"Target resolution failure for '{cleaned}': {str(e)}")

    # Check link-local / cloud metadata subnets
    if (ip_obj.version == 4 and ip_obj in LINK_LOCAL_NETWORK_V4) or \
       (ip_obj.version == 6 and ip_obj in LINK_LOCAL_NETWORK_V6):
        raise ValueError(
            f"SSRF Protection Alert: Target resolves to link-local/cloud metadata IP ({ip_obj}) which is prohibited."
        )

    # Check private/loopback if private scanning is strictly disallowed
    if not allow_private:
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_multicast:
            raise ValueError(
                f"SSRF Protection Alert: Scanning private/internal network addresses ({ip_obj}) is restricted."
            )

    return True, str(ip_obj)


class SlidingWindowRateLimiterMiddleware(BaseHTTPMiddleware):
    """
    In-memory sliding-window rate limiter middleware.
    Tracks client request frequency and protects the API against denial-of-service/flooding.
    """
    def __init__(self, app, requests_per_minute: int = 120):
        super().__init__(app)
        self.requests_per_minute = requests_per_minute
        self.request_records = defaultdict(list)

    async def dispatch(self, request: Request, call_next):
        # Exempt health check and static assets from rate limiting
        path = request.url.path
        if path == "/health" or path.startswith("/static") or path == "/favicon.ico":
            return await call_next(request)

        # Identify client IP
        client_ip = request.client.host if request.client else "127.0.0.1"
        # Handle X-Forwarded-For if behind reverse proxy
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            client_ip = forwarded.split(",")[0].strip()

        now = time.time()
        window_start = now - 60.0

        # Prune old timestamps
        timestamps = [t for t in self.request_records[client_ip] if t > window_start]
        self.request_records[client_ip] = timestamps

        remaining = max(0, self.requests_per_minute - len(timestamps))

        if len(timestamps) >= self.requests_per_minute:
            retry_after = int(60.0 - (now - timestamps[0])) if timestamps else 60
            response = Response(
                content='{"detail":"Rate limit exceeded. Please slow down your security requests.","status":429}',
                status_code=429,
                media_type="application/json"
            )
            response.headers["Retry-After"] = str(max(1, retry_after))
            response.headers["X-RateLimit-Limit"] = str(self.requests_per_minute)
            response.headers["X-RateLimit-Remaining"] = "0"
            return response

        # Record this request
        self.request_records[client_ip].append(now)

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(self.requests_per_minute)
        response.headers["X-RateLimit-Remaining"] = str(max(0, remaining - 1))
        return response
