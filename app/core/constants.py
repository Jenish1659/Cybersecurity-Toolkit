"""Application-wide constants for Cybersecurity Toolkit."""

APP_NAME = "Cybersecurity Toolkit"
APP_VERSION = "1.0.0"

RISK_LEVELS = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")

TOOL_TYPES = {
    "PORT_SCANNER": "port_scanner",
    "FILE_HASHER": "file_hasher",
    "PASSWORD_AUDITOR": "password_auditor",
    "IP_INFO": "ipinfo",
    "HEADER_CHECKER": "header_checker",
    "LOG_ANALYZER": "log_analyzer",
}

DEFAULT_LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
