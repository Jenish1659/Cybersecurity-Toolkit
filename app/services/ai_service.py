import os
import httpx
from typing import Dict, Any, Optional

def generate_security_analysis(
    module_type: str,
    finding_summary: str,
    raw_data: Dict[str, Any],
    api_key: Optional[str] = None
) -> Dict[str, Any]:
    """
    Generates intelligent cybersecurity reasoning, risk assessments, and actionable recommendations.
    Uses an offline heuristic intelligence engine by default, or an external LLM API if key is provided.
    """
    # Check if external AI API key is supplied
    custom_key = api_key or os.getenv("GEMINI_API_KEY") or os.getenv("OPENAI_API_KEY")
    
    if custom_key and os.getenv("GEMINI_API_KEY"):
        try:
            return call_gemini_analysis(module_type, finding_summary, raw_data, custom_key)
        except Exception:
            # Fall back to expert heuristic reasoning
            pass

    return generate_heuristic_analysis(module_type, finding_summary, raw_data)

def generate_heuristic_analysis(
    module_type: str,
    finding_summary: str,
    raw_data: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Expert heuristic reasoning engine translating raw metrics into SOC-level intelligence.
    """
    analysis = {
        "engine": "Built-in Cybersecurity Heuristic Intelligence",
        "module": module_type,
        "executive_summary": "",
        "threat_assessment": "",
        "potential_impact": "",
        "risk_level": "LOW",
        "actionable_recommendations": []
    }

    if module_type == "port_scanner":
        open_ports = raw_data.get("open_ports", [])
        port_numbers = [p["port"] for p in open_ports]
        
        if not open_ports:
            analysis["executive_summary"] = "Port scan completed with zero exposed TCP services on scanned targets."
            analysis["threat_assessment"] = "The system is exhibiting strong perimeter defense. All probed ports are closed or filtered by firewall rules."
            analysis["potential_impact"] = "Minimal exposure. Network services appear protected from remote reconnaissance."
            analysis["risk_level"] = "INFO"
            analysis["actionable_recommendations"] = [
                "Continue maintaining least-privilege firewall ingress policies.",
                "Schedule recurring perimeter scans to detect configuration drift."
            ]
        else:
            risky_ports = [p for p in port_numbers if p in (21, 23, 3389, 445, 1433, 3306, 5432, 6379, 27017)]
            web_ports = [p for p in port_numbers if p in (80, 443, 8080, 8443, 8000)]
            ssh_ports = [p for p in port_numbers if p == 22]
            
            analysis["executive_summary"] = f"Detected {len(open_ports)} exposed TCP port(s) on target {raw_data.get('target')}."
            
            if risky_ports:
                analysis["risk_level"] = "HIGH"
                analysis["threat_assessment"] = f"High-risk services exposed: Ports {risky_ports} (e.g. database, remote desktop, legacy FTP/Telnet). Exposing these services directly to untrusted networks invites credential spraying, ransomware, and unauthorized data exfiltration."
                analysis["potential_impact"] = "High probability of lateral movement, brute-force exploitation, or unauthenticated database access."
                analysis["actionable_recommendations"] = [
                    "Immediately bind database and admin services to localhost (127.0.0.1) or place them behind a secure VPN / Bastion host.",
                    "Restrict port access via IP whitelist firewall rules (iptables / AWS Security Groups).",
                    "Enforce SSH key-only authentication and disable root login on port 22.",
                    "Disable legacy unencrypted protocols (FTP port 21, Telnet port 23) in favor of SFTP/SSH."
                ]
            elif web_ports or ssh_ports:
                analysis["risk_level"] = "LOW"
                analysis["threat_assessment"] = "Standard web and management services are reachable. Verify that software versions are patched and SSL/TLS certificates are active."
                analysis["potential_impact"] = "Standard public web attack surface (XSS, SQLi, SSRF) depending on underlying application logic."
                analysis["actionable_recommendations"] = [
                    "Ensure Web Application Firewall (WAF) is active in front of HTTP/HTTPS services.",
                    "Implement fail2ban or intrusion prevention on management ports like SSH (22)."
                ]

    elif module_type == "log_analyzer":
        category_breakdown = raw_data.get("category_breakdown", {})
        brute_force = raw_data.get("brute_force_detections", [])
        overall_severity = raw_data.get("overall_severity", "CLEAN")
        
        analysis["risk_level"] = overall_severity if overall_severity != "CLEAN" else "INFO"
        
        if brute_force or "SQL Injection" in category_breakdown or "Command Injection" in category_breakdown:
            sqli_count = category_breakdown.get("SQL Injection", 0)
            cmdi_count = category_breakdown.get("Command Injection", 0)
            bf_count = len(brute_force)
            
            analysis["executive_summary"] = f"Critical security anomalies detected in log records: {bf_count} brute-force actor(s), {sqli_count} SQL injection signature(s), {cmdi_count} command injection probe(s)."
            analysis["threat_assessment"] = "Active adversary activity identified. Multiple attacker IPs are attempting automated credential stuffing and web application exploitation against your server."
            analysis["potential_impact"] = "Risk of account takeover, unauthorized administrative access, data leak via database exfiltration, or remote shell execution."
            analysis["actionable_recommendations"] = [
                "Block offending IP addresses immediately at the perimeter firewall/WAF layer.",
                "Enable rate limiting and Account Lockout policies after 5 failed authentication attempts.",
                "Enforce Multi-Factor Authentication (MFA) across all remote access services.",
                "Verify parameterized SQL queries are used across backend endpoints.",
                "Audit recent successful logins from flagged IPs to verify if any attack succeeded."
            ]
        elif overall_severity == "MEDIUM":
            analysis["executive_summary"] = "Log analysis detected automated security scanner probes and sensitive file discovery attempts."
            analysis["threat_assessment"] = "Reconnaissance activity observed (e.g. searching for .env, .git, or CMS admin panels). Scanners are profiling your infrastructure for known CVEs."
            analysis["potential_impact"] = "Information disclosure if sensitive configuration files or backup archives are exposed to public web roots."
            analysis["actionable_recommendations"] = [
                "Ensure web server configuration denies access to hidden dot-files (e.g., .env, .git, .htaccess).",
                "Configure honeypot / fail2ban jails to auto-drop IP addresses probing non-existent admin endpoints."
            ]
        else:
            analysis["executive_summary"] = "No critical threat signatures or brute-force anomalies discovered in provided log entries."
            analysis["threat_assessment"] = "Log patterns appear consistent with normal operational traffic."
            analysis["potential_impact"] = "Low immediate risk."
            analysis["actionable_recommendations"] = [
                "Maintain centralized SIEM logging with automated alerting on authentication spikes.",
                "Ensure log retention policies comply with security standards (e.g., 90-365 days)."
            ]

    elif module_type == "header_checker":
        grade = raw_data.get("grade", "F")
        score = raw_data.get("score", 0)
        missing_count = raw_data.get("missing_count", 0)
        
        if score >= 85:
            analysis["risk_level"] = "LOW"
            analysis["executive_summary"] = f"Strong HTTP security posture achieved (Grade {grade}, Score {score}/100)."
            analysis["threat_assessment"] = "The web server properly implements critical defensive headers (HSTS, CSP, X-Frame-Options) protecting clients against common browser-side vectors."
            analysis["potential_impact"] = "Low risk of clickjacking, SSL stripping, and MIME confusion."
            analysis["actionable_recommendations"] = [
                "Review CSP reporting endpoints (`report-uri` / `report-to`) to catch policy violations.",
                "Consider adding HSTS preload directive once HTTPS stability is validated."
            ]
        else:
            analysis["risk_level"] = "HIGH" if score < 50 else "MEDIUM"
            analysis["executive_summary"] = f"Suboptimal HTTP security configuration (Grade {grade}, Score {score}/100). {missing_count} security header(s) absent."
            analysis["threat_assessment"] = "Missing defense-in-depth headers leaves visitors vulnerable to Cross-Site Scripting (XSS), Clickjacking iframe embedding, and SSL downgrade attacks."
            analysis["potential_impact"] = "Compromised user sessions, keystroke logging via iframe overlay, and potential unencrypted HTTP cookie transmission."
            analysis["actionable_recommendations"] = [
                "Deploy `Content-Security-Policy` to control trusted script execution and eliminate inline script vectors.",
                "Enable `Strict-Transport-Security: max-age=31536000; includeSubDomains` to enforce HTTPS exclusively.",
                "Set `X-Frame-Options: DENY` or `SAMEORIGIN` to eliminate Clickjacking risks.",
                "Set `X-Content-Type-Options: nosniff` to prevent browser MIME-type sniffing exploits."
            ]

    elif module_type == "password_checker":
        strength = raw_data.get("strength", "WEAK")
        entropy = raw_data.get("entropy_bits", 0)
        
        if strength in ("STRONG", "VERY_STRONG"):
            analysis["risk_level"] = "LOW"
            analysis["executive_summary"] = f"Robust password security (Rating: {strength}, Entropy: {entropy} bits)."
            analysis["threat_assessment"] = "Sufficient keyspace resistance against high-performance offline hash cracking clusters (Hashcat/John the Ripper)."
            analysis["potential_impact"] = "Extremely low probability of dictionary or brute-force compromise."
            analysis["actionable_recommendations"] = [
                "Store password hashes strictly using modern adaptive hashing functions (Argon2id, bcrypt, or PBKDF2).",
                "Pair strong passwords with Hardware Security Keys (FIDO2 / WebAuthn) or Authenticator MFA."
            ]
        else:
            analysis["risk_level"] = "CRITICAL" if strength == "VERY_WEAK" else "HIGH"
            analysis["executive_summary"] = f"Vulnerable password strength (Rating: {strength}, Entropy: {entropy} bits)."
            analysis["threat_assessment"] = "Weak keyspace entropy allows attackers to crack this credential in seconds using rainbow tables, standard wordlists (rockyou.txt), or automated brute-force."
            analysis["potential_impact"] = "Immediate risk of credential stuffing and identity compromise across services."
            analysis["actionable_recommendations"] = [
                "Increase passphrase length to at least 14-16 characters or use a 4-word passphrase.",
                "Never reuse passwords across different corporate or personal accounts.",
                "Utilize a dedicated password manager to generate cryptographically random credentials."
            ]

    elif module_type == "file_hasher":
        integrity = raw_data.get("integrity_status", "UNVERIFIED")
        if integrity == "VERIFIED":
            analysis["risk_level"] = "INFO"
            analysis["executive_summary"] = "Cryptographic integrity verified. File matches the expected hash signature perfectly."
            analysis["threat_assessment"] = "No evidence of file tampering, bit rot, or payload injection."
            analysis["potential_impact"] = "Authenticity and integrity are guaranteed."
            analysis["actionable_recommendations"] = [
                "Maintain digital signature or hash baseline in a tamper-resistant ledger or database."
            ]
        elif integrity == "TAMPERED / MISMATCH":
            analysis["risk_level"] = "CRITICAL"
            analysis["executive_summary"] = "Hash mismatch detected! File differs from the expected integrity baseline."
            analysis["threat_assessment"] = "The file has been modified, corrupted, or altered in transit. Possible man-in-the-middle payload substitution or unauthorized modification."
            analysis["potential_impact"] = "High risk of executing trojanized binaries or modified documents."
            analysis["actionable_recommendations"] = [
                "Quarantine the file immediately and refrain from execution.",
                "Re-download the file from an authoritative, HTTPS-secured source with verified GPG signature."
            ]
        else:
            analysis["risk_level"] = "INFO"
            analysis["executive_summary"] = "Multi-hash signature generated successfully for file baseline."
            analysis["threat_assessment"] = "SHA-256 and SHA-512 provide collision-resistant digital fingerprints."
            analysis["potential_impact"] = "Baseline established for future integrity comparison."
            analysis["actionable_recommendations"] = [
                "Record this SHA-256 signature in your configuration management or file integrity monitoring (FIM) database."
            ]

    return analysis

def call_gemini_analysis(
    module_type: str,
    finding_summary: str,
    raw_data: Dict[str, Any],
    api_key: str
) -> Dict[str, Any]:
    """Optional external LLM reasoning call."""
    # Placeholder for direct Gemini REST call when user injects key
    return generate_heuristic_analysis(module_type, finding_summary, raw_data)
