import re
from typing import Dict, Any, List
from collections import defaultdict, Counter

# Regular expressions for signature threat detection in logs
THREAT_SIGNATURES = [
    {
        "category": "SQL Injection",
        "severity": "CRITICAL",
        "regex": re.compile(r"(?i)(union(\s+all)?\s+select|select\s+.*\s+from|\b(or|and)\b\s+['\"0-9\(\)]+=['\"0-9\(\)]+|sleep\(\s*\d+\s*\)|waitfor\s+delay|information_schema|--\s*$|;\s*drop\s+table)", re.IGNORECASE),
        "description": "Attempt to manipulate backend database queries to extract or corrupt data."
    },
    {
        "category": "Directory / Path Traversal",
        "severity": "HIGH",
        "regex": re.compile(r"(?i)(\.\./|\.\.\\|\%2e\%2e\%2f|\%2e\%2e\/|\/etc\/(passwd|shadow|hosts)|c:\\windows\\system32|win\.ini|boot\.ini)", re.IGNORECASE),
        "description": "Attempt to navigate outside designated directory to access sensitive system files."
    },
    {
        "category": "Cross-Site Scripting (XSS)",
        "severity": "HIGH",
        "regex": re.compile(r"(?i)(<script[^>]*>|javascript\s*:|onerror\s*=|onload\s*=|alert\(|document\.cookie|<svg\/onload)", re.IGNORECASE),
        "description": "Attempt to inject malicious client-side JavaScript into web applications."
    },
    {
        "category": "Command Injection",
        "severity": "CRITICAL",
        "regex": re.compile(r"(?i)(;\s*(id|whoami|cat\s+/etc|uname\s+-a|wget\s+http|curl\s+http|nc\s+-e|bash\s+-i|cmd\.exe|powershell))", re.IGNORECASE),
        "description": "Attempt to execute arbitrary system-level shell commands on the server."
    },
    {
        "category": "Vulnerability Scanner Fingerprint",
        "severity": "MEDIUM",
        "regex": re.compile(r"(?i)(nikto|sqlmap|nmap|masscan|acunetix|dirbuster|gobuster|wpscan|zgrab|nessus|openvas)", re.IGNORECASE),
        "description": "Automated security tool probing infrastructure for vulnerabilities."
    },
    {
        "category": "Sensitive File Probing",
        "severity": "MEDIUM",
        "regex": re.compile(r"(?i)(\.env|\.git\/|\.aws\/|wp-config\.php|id_rsa|\.htpasswd|phpinfo\.php|config\.json|docker-compose\.yml)", re.IGNORECASE),
        "description": "Targeted search for credential configuration files or source code repositories."
    }
]

# Patterns for detecting authentication events
AUTH_FAILED_REGEX = re.compile(
    r"(?i)(failed\s+password|authentication\s+failure|failed\s+login|invalid\s+user|auth\s+fail|login\s+failed)",
    re.IGNORECASE
)
AUTH_SUCCESS_REGEX = re.compile(
    r"(?i)(accepted\s+password|session\s+opened|successful\s+login|login\s+successful)",
    re.IGNORECASE
)
IP_EXTRACT_REGEX = re.compile(
    r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
)
USER_EXTRACT_REGEX = re.compile(
    r"(?i)(?:for|user(?:name)?)\s+([a-zA-Z0-9_\-\.]+)"
)

def analyze_log_content(log_content: str, brute_force_threshold: int = 3) -> Dict[str, Any]:
    """
    Parses and analyzes server log content for attacks, brute-force anomalies, and suspicious patterns.
    """
    lines = log_content.strip().splitlines()
    total_lines = len(lines)
    
    events: List[Dict[str, Any]] = []
    ip_failed_logins = defaultdict(int)
    ip_failed_users = defaultdict(set)
    ip_threat_categories = defaultdict(set)
    ip_all_activity = defaultdict(int)
    category_counts = Counter()
    
    for idx, line in enumerate(lines, start=1):
        if not line.strip():
            continue
            
        ip_match = IP_EXTRACT_REGEX.search(line)
        source_ip = ip_match.group(0) if ip_match else "UNKNOWN_IP"
        ip_all_activity[source_ip] += 1

        # Check for web / signature attacks
        for sig in THREAT_SIGNATURES:
            if sig["regex"].search(line):
                category = sig["category"]
                severity = sig["severity"]
                category_counts[category] += 1
                ip_threat_categories[source_ip].add(category)
                events.append({
                    "line_number": idx,
                    "source_ip": source_ip,
                    "category": category,
                    "severity": severity,
                    "description": sig["description"],
                    "raw_line": line.strip()
                })
                break  # Record highest priority match per line

        # Check for authentication failures
        if AUTH_FAILED_REGEX.search(line):
            ip_failed_logins[source_ip] += 1
            user_match = USER_EXTRACT_REGEX.search(line)
            if user_match:
                ip_failed_users[source_ip].add(user_match.group(1))

    # Detect Brute Force attackers
    brute_force_ips = []
    for ip, count in ip_failed_logins.items():
        if count >= brute_force_threshold:
            category_counts["Brute Force / Password Guessing"] += count
            ip_threat_categories[ip].add("Brute Force Attack")
            targeted_users = list(ip_failed_users[ip]) if ip in ip_failed_users else ["unknown"]
            brute_force_ips.append({
                "ip": ip,
                "failed_attempts": count,
                "targeted_users": targeted_users,
                "severity": "CRITICAL" if count >= 10 else "HIGH",
                "reason": f"Detected {count} failed login attempts (exceeds threshold of {brute_force_threshold})."
            })
            events.append({
                "line_number": 0,
                "source_ip": ip,
                "category": "Brute Force Attack",
                "severity": "CRITICAL" if count >= 10 else "HIGH",
                "description": f"Multiple authentication failures ({count} attempts) targeting {', '.join(targeted_users[:3])}.",
                "raw_line": f"Aggregated Anomaly: {count} failed login attempts from IP {ip}"
            })

    # Build Top Attacker Profiles
    attacker_profiles = []
    for ip, categories in ip_threat_categories.items():
        failed_count = ip_failed_logins.get(ip, 0)
        total_events = ip_all_activity.get(ip, 0)
        
        # Calculate attacker risk score (0-100)
        score = min(100, (failed_count * 15) + (len(categories) * 20))
        risk = "CRITICAL" if score >= 75 else ("HIGH" if score >= 50 else ("MEDIUM" if score >= 25 else "LOW"))
        
        attacker_profiles.append({
            "ip": ip,
            "threat_score": score,
            "risk_level": risk,
            "attack_types": list(categories),
            "failed_logins": failed_count,
            "total_requests": total_events
        })

    attacker_profiles.sort(key=lambda x: x["threat_score"], reverse=True)

    # Determine overall system security posture
    overall_severity = "CLEAN"
    if any(p["risk_level"] == "CRITICAL" for p in attacker_profiles) or category_counts.get("SQL Injection", 0) > 0:
        overall_severity = "CRITICAL"
    elif any(p["risk_level"] == "HIGH" for p in attacker_profiles) or len(brute_force_ips) > 0:
        overall_severity = "HIGH"
    elif len(events) > 0:
        overall_severity = "MEDIUM"

    return {
        "total_lines_analyzed": total_lines,
        "total_threat_events": len(events),
        "overall_severity": overall_severity,
        "category_breakdown": dict(category_counts),
        "brute_force_detections": brute_force_ips,
        "top_attackers": attacker_profiles[:10],
        "events": events[:100]  # Return top 100 events for UI performance
    }
