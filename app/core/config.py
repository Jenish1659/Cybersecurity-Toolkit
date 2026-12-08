import os
from pathlib import Path

# Base directory paths
BASE_DIR = Path(__file__).resolve().parent.parent.parent
APP_DIR = BASE_DIR / "app"
IS_VERCEL = bool(os.getenv("VERCEL") or os.getenv("VERCEL_ENV"))
DATA_DIR = Path("/tmp/data") if IS_VERCEL else (BASE_DIR / "data")
SAMPLES_DIR = BASE_DIR / "samples"

# Ensure data directory exists
DATA_DIR.mkdir(parents=True, exist_ok=True)

# Database config
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{DATA_DIR}/toolkit_history.db")
DB_PATH = DATA_DIR / "toolkit_history.db"

# Security & Defensive Guardrails
ALLOW_PRIVATE_SCAN = os.getenv("ALLOW_PRIVATE_SCAN", "true").lower() in ("true", "1", "yes")
RATE_LIMIT_PER_MINUTE = int(os.getenv("RATE_LIMIT_PER_MINUTE", "120"))

# Threat Intelligence Feed Keys (Optional)
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()

# Port Scanner Settings
DEFAULT_SCAN_TIMEOUT = 1.0  # seconds
MAX_THREADS_PORT_SCAN = 100
MAX_PORT_RANGE_LIMIT = 65535

# Common ports dictionary with known services and standard protocols
COMMON_PORTS = {
    20: "FTP-Data (File Transfer)",
    21: "FTP (File Transfer Control)",
    22: "SSH (Secure Shell)",
    23: "Telnet (Unencrypted Text)",
    25: "SMTP (Simple Mail Transfer)",
    53: "DNS (Domain Name System)",
    67: "DHCP (Server)",
    68: "DHCP (Client)",
    69: "TFTP (Trivial File Transfer)",
    80: "HTTP (Hypertext Transfer Protocol)",
    110: "POP3 (Post Office Protocol v3)",
    119: "NNTP (Network News Transfer)",
    123: "NTP (Network Time Protocol)",
    135: "MS-RPC (Microsoft RPC)",
    139: "NetBIOS (Session Service)",
    143: "IMAP (Internet Message Access)",
    161: "SNMP (Simple Network Mgmt)",
    194: "IRC (Internet Relay Chat)",
    389: "LDAP (Lightweight Directory Access)",
    443: "HTTPS (HTTP Secure / SSL/TLS)",
    445: "SMB (Server Message Block / Windows Share)",
    465: "SMTPS (SMTP over SSL)",
    514: "Syslog",
    587: "SMTP (Message Submission)",
    636: "LDAPS (Secure LDAP)",
    993: "IMAPS (IMAP over SSL)",
    995: "POP3S (POP3 over SSL)",
    1433: "MSSQL (Microsoft SQL Server)",
    1521: "Oracle Database",
    2049: "NFS (Network File System)",
    3306: "MySQL Database",
    3389: "RDP (Remote Desktop Protocol)",
    5432: "PostgreSQL Database",
    5900: "VNC (Virtual Network Computing)",
    6379: "Redis In-Memory Database",
    8000: "HTTP-Alt (Dev Server)",
    8080: "HTTP-Proxy / Alternate Web Server",
    8443: "HTTPS-Alt (Secure Web Management)",
    8888: "HTTP-Alt / Jupyter / Proxy",
    9000: "SonarQube / FastCGI / Portainer",
    9200: "Elasticsearch REST API",
    27017: "MongoDB Database",
}

# Top 20 essential quick ports
TOP_QUICK_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 5432, 6379, 8000, 8080, 8443]

# HTTP Security Headers to check and their standard severity weighting
CRITICAL_SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "name": "HTTP Strict Transport Security (HSTS)",
        "importance": "High",
        "description": "Enforces secure (HTTPS) connections and prevents SSL stripping / downgrade attacks.",
        "recommended": "max-age=31536000; includeSubDomains; preload",
        "weight": 20
    },
    "Content-Security-Policy": {
        "name": "Content Security Policy (CSP)",
        "importance": "Critical",
        "description": "Restricts sources of executable scripts, stylesheets, and resources to prevent XSS and data injection.",
        "recommended": "default-src 'self'; script-src 'self'; object-src 'none';",
        "weight": 25
    },
    "X-Frame-Options": {
        "name": "X-Frame-Options",
        "importance": "High",
        "description": "Protects against Clickjacking attacks by forbidding rendering in iframes/frames.",
        "recommended": "DENY or SAMEORIGIN",
        "weight": 15
    },
    "X-Content-Type-Options": {
        "name": "X-Content-Type-Options",
        "importance": "Medium",
        "description": "Prevents MIME-type sniffing by enforcing declared Content-Type header.",
        "recommended": "nosniff",
        "weight": 15
    },
    "Referrer-Policy": {
        "name": "Referrer-Policy",
        "importance": "Medium",
        "description": "Controls how much referrer information (URLs, query parameters) is shared with third parties.",
        "recommended": "strict-origin-when-cross-origin",
        "weight": 10
    },
    "Permissions-Policy": {
        "name": "Permissions-Policy (formerly Feature-Policy)",
        "importance": "Medium",
        "description": "Restricts browser APIs and features like camera, microphone, geolocation, and USB.",
        "recommended": "camera=(), microphone=(), geolocation=()",
        "weight": 15
    }
}
