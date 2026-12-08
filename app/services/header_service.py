import httpx
from typing import Dict, Any, List
from app.core.config import CRITICAL_SECURITY_HEADERS
from app.core.security import validate_target_safety

def audit_security_headers(target_url: str) -> Dict[str, Any]:
    """
    Scans a web application URL and evaluates its HTTP security headers posture.
    """
    url = target_url.strip()
    if not url.startswith("http://") and not url.startswith("https://"):
        url = f"https://{url}"

    # Validate target URL against SSRF and cloud metadata access
    validate_target_safety(url)

    headers_received: Dict[str, str] = {}
    status_code = None
    response_url = url
    error_msg = None

    try:
        with httpx.Client(
            timeout=5.0,
            follow_redirects=True,
            verify=False,  # nosec: B501
            headers={"User-Agent": "CybersecurityToolkit-Auditor/1.0"}
        ) as client:
            response = client.get(url)
            status_code = response.status_code
            response_url = str(response.url)
            # Store lowercase headers for case-insensitive matching
            for k, v in response.headers.items():
                headers_received[k.lower()] = v
    except httpx.RequestError as e:
        # If HTTPS fails, try HTTP fallback
        if url.startswith("https://"):
            try:
                fallback_url = url.replace("https://", "http://", 1)
                with httpx.Client(
                    timeout=5.0,
                    follow_redirects=True,
                    headers={"User-Agent": "CybersecurityToolkit-Auditor/1.0"}
                ) as client:
                    response = client.get(fallback_url)
                    status_code = response.status_code
                    response_url = str(response.url)
                    for k, v in response.headers.items():
                        headers_received[k.lower()] = v
            except Exception as ex:
                raise ValueError(f"Failed to connect to target '{url}': {str(ex)}")
        else:
            raise ValueError(f"Failed to connect to target '{url}': {str(e)}")

    findings: List[Dict[str, Any]] = []
    total_score = 0
    max_possible_score = sum(item["weight"] for item in CRITICAL_SECURITY_HEADERS.values())

    for header_name, meta in CRITICAL_SECURITY_HEADERS.items():
        lower_name = header_name.lower()
        val = headers_received.get(lower_name)
        
        is_present = val is not None
        is_weak = False
        quality_notes = []

        if is_present:
            # Check for weak configurations
            if header_name == "X-Frame-Options":
                if val.upper() not in ("DENY", "SAMEORIGIN"):
                    is_weak = True
                    quality_notes.append("Value should typically be 'DENY' or 'SAMEORIGIN'.")
            elif header_name == "Strict-Transport-Security":
                if "max-age" not in val.lower():
                    is_weak = True
                    quality_notes.append("Missing max-age directive.")
            elif header_name == "Content-Security-Policy":
                if "unsafe-inline" in val or "unsafe-eval" in val:
                    quality_notes.append("Contains 'unsafe-inline' or 'unsafe-eval' which weakens XSS protection.")
            
            if is_weak:
                points = int(meta["weight"] * 0.5)
                status = "WEAK"
            else:
                points = meta["weight"]
                status = "PRESENT"
            total_score += points
        else:
            status = "MISSING"

        findings.append({
            "header": header_name,
            "display_name": meta["name"],
            "importance": meta["importance"],
            "weight": meta["weight"],
            "status": status,
            "value": val if val else None,
            "recommended": meta["recommended"],
            "description": meta["description"],
            "quality_notes": quality_notes
        })

    # Information Disclosure Warnings
    info_leaks = []
    if "server" in headers_received:
        info_leaks.append({
            "header": "Server",
            "value": headers_received["server"],
            "risk": "Reveals server software and version (e.g. Apache/2.4.41), assisting attacker fingerprinting."
        })
    if "x-powered-by" in headers_received:
        info_leaks.append({
            "header": "X-Powered-By",
            "value": headers_received["x-powered-by"],
            "risk": "Reveals backend runtime/framework (e.g. PHP/7.4, Express), assisting targeted exploit delivery."
        })

    # Calculate normalized score 0-100 and Grade
    normalized_score = round((total_score / max_possible_score) * 100)
    if info_leaks:
        normalized_score = max(0, normalized_score - (5 * len(info_leaks)))

    if normalized_score >= 95:
        grade = "A+"
        color = "#00ff9d"
    elif normalized_score >= 85:
        grade = "A"
        color = "#00e676"
    elif normalized_score >= 70:
        grade = "B"
        color = "#00d2ff"
    elif normalized_score >= 50:
        grade = "C"
        color = "#ffb300"
    elif normalized_score >= 30:
        grade = "D"
        color = "#ff9100"
    else:
        grade = "F"
        color = "#ff3b5c"

    # Server remediation snippet
    nginx_config = "\n".join([
        f"add_header {f['header']} \"{f['recommended']}\" always;"
        for f in findings if f["status"] == "MISSING"
    ])
    apache_config = "\n".join([
        f"Header always set {f['header']} \"{f['recommended']}\""
        for f in findings if f["status"] == "MISSING"
    ])

    return {
        "url": url,
        "effective_url": response_url,
        "status_code": status_code,
        "score": normalized_score,
        "grade": grade,
        "grade_color": color,
        "total_headers_checked": len(CRITICAL_SECURITY_HEADERS),
        "present_count": sum(1 for f in findings if f["status"] == "PRESENT"),
        "missing_count": sum(1 for f in findings if f["status"] == "MISSING"),
        "weak_count": sum(1 for f in findings if f["status"] == "WEAK"),
        "findings": findings,
        "information_disclosure": info_leaks,
        "raw_headers": headers_received,
        "remediation_snippets": {
            "nginx": nginx_config,
            "apache": apache_config
        }
    }
