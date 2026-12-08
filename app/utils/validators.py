"""Input validation helpers."""

import re

HOSTNAME_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)


def is_valid_port(port: int) -> bool:
    """Returns True if port is within valid TCP/UDP range 1-65535."""
    return isinstance(port, int) and 1 <= port <= 65535


def is_valid_hostname(hostname: str) -> bool:
    """Returns True if hostname matches RFC-compliant label rules."""
    if not hostname or not isinstance(hostname, str):
        return False
    return bool(HOSTNAME_REGEX.match(hostname.strip()))
