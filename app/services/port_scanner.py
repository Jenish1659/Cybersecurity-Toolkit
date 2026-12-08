import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any, Union
from app.core.config import COMMON_PORTS, TOP_QUICK_PORTS, DEFAULT_SCAN_TIMEOUT, MAX_THREADS_PORT_SCAN
from app.core.security import validate_target_safety

def parse_port_input(port_input: Union[str, List[int]]) -> List[int]:
    """
    Parses various port input formats:
    - 'quick' or 'top' -> TOP_QUICK_PORTS
    - '80,443,8080' -> [80, 443, 8080]
    - '8000-8010' -> [8000, 8001, ..., 8010]
    - '22, 80-82, 443' -> [22, 80, 81, 82, 443]
    """
    if isinstance(port_input, list):
        return sorted(list(set(p for p in port_input if 1 <= p <= 65535)))
    
    if not port_input or port_input.strip().lower() in ("quick", "top", "common"):
        return list(TOP_QUICK_PORTS)
    
    ports = set()
    parts = port_input.replace(" ", "").split(",")
    for part in parts:
        if not part:
            continue
        if "-" in part:
            try:
                start_p, end_p = part.split("-", 1)
                start_p, end_p = int(start_p), int(end_p)
                if start_p > end_p:
                    start_p, end_p = end_p, start_p
                # Cap range limit to prevent memory exhaustion
                if end_p - start_p > 1000:
                    end_p = start_p + 1000
                for p in range(start_p, end_p + 1):
                    if 1 <= p <= 65535:
                        ports.add(p)
            except ValueError:
                continue
        else:
            try:
                p = int(part)
                if 1 <= p <= 65535:
                    ports.add(p)
            except ValueError:
                continue
                
    return sorted(list(ports)) if ports else list(TOP_QUICK_PORTS)

def grab_service_banner(ip: str, port: int, timeout: float = 0.8) -> str:
    """Attempts to grab the service banner from an open port."""
    banner = ""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            # Probe based on likely port
            if port in (80, 8080, 8000):
                s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            elif port == 21:
                pass  # FTP typically speaks first
            elif port == 22:
                pass  # SSH speaks first
            else:
                s.sendall(b"\r\n")
            
            data = s.recv(256)
            if data:
                banner = data.decode("utf-8", errors="ignore").strip().splitlines()[0]
    except Exception:
        pass
    return banner[:80] if banner else ""

def scan_single_port(target_ip: str, port: int, timeout: float = DEFAULT_SCAN_TIMEOUT) -> Dict[str, Any]:
    """Scans a single TCP port on target IP and determines status."""
    start_time = time.perf_counter()
    service_name = COMMON_PORTS.get(port)
    if not service_name:
        try:
            service_name = socket.getservbyport(port, "tcp").upper()
        except Exception:
            service_name = "Unknown Service"
            
    status = "CLOSED"
    banner = ""
    latency_ms = 0.0

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((target_ip, port))
            elapsed = (time.perf_counter() - start_time) * 1000
            latency_ms = round(elapsed, 2)
            
            if result == 0:
                status = "OPEN"
                banner = grab_service_banner(target_ip, port, timeout=0.6)
            elif result in (10035, 10060, 110, 11):  # WSAETIMEDOUT / ETIMEDOUT
                status = "FILTERED"
            else:
                status = "CLOSED"
    except socket.timeout:
        status = "FILTERED"
        latency_ms = round(timeout * 1000, 2)
    except Exception:
        status = "CLOSED"
        
    return {
        "port": port,
        "service": service_name,
        "status": status,
        "banner": banner,
        "latency_ms": latency_ms
    }

def run_port_scan(
    target: str,
    port_input: Union[str, List[int]] = "quick",
    timeout: float = DEFAULT_SCAN_TIMEOUT,
    max_threads: int = MAX_THREADS_PORT_SCAN
) -> Dict[str, Any]:
    """
    Executes a multi-threaded TCP port scan against the target host.
    """
    clean_target = target.strip().replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
    if not clean_target:
        raise ValueError("Invalid target host or IP.")
        
    # SSRF & Target Safety Validation
    _, resolved_ip = validate_target_safety(clean_target)

    ports_to_scan = parse_port_input(port_input)
    results = []
    
    start_total = time.perf_counter()
    
    with ThreadPoolExecutor(max_workers=min(max_threads, max(1, len(ports_to_scan)))) as executor:
        futures = {executor.submit(scan_single_port, resolved_ip, port, timeout): port for port in ports_to_scan}
        for future in as_completed(futures):
            try:
                res = future.result()
                results.append(res)
            except Exception as ex:
                port = futures[future]
                results.append({
                    "port": port,
                    "service": COMMON_PORTS.get(port, "Unknown"),
                    "status": "ERROR",
                    "banner": str(ex),
                    "latency_ms": 0.0
                })

    # Sort results by port number
    results.sort(key=lambda x: x["port"])
    
    scan_duration = round(time.perf_counter() - start_total, 3)
    open_ports = [r for r in results if r["status"] == "OPEN"]
    closed_ports = [r for r in results if r["status"] == "CLOSED"]
    filtered_ports = [r for r in results if r["status"] == "FILTERED"]
    
    # Assess security status, hack probability, and unauthorized access risk
    # Specifically evaluates whether the host is SECURE or exposed to CRITICAL hacking risks
    critical_ports = [23, 445, 6379, 27017, 3389, 21, 1433, 3306, 5432]
    open_port_numbers = [r["port"] for r in open_ports]

    if any(cp in open_port_numbers for cp in [23, 445, 6379, 27017]):
        risk_level = "CRITICAL"
        security_status = "CRITICAL"
        hack_chance = "VERY HIGH"
        access_verdict = (
            "CRITICAL VULNERABILITY DETECTED: Very high chances to get hacked! Highly dangerous services "
            "(such as SMB, Telnet, or unauthenticated NoSQL/Redis) are exposed. Anyone on the network can easily access, "
            "probe, and attempt remote code execution (RCE) or complete system compromise."
        )
    elif any(cp in open_port_numbers for cp in critical_ports):
        risk_level = "HIGH"
        security_status = "CRITICAL"
        hack_chance = "HIGH"
        access_verdict = (
            "CRITICAL RISK: High chances to get hacked! Sensitive remote administration or database ports "
            "(such as RDP, FTP, MySQL, or Postgres) are directly exposed to the network. Anyone can easily access and launch "
            "automated credential brute-force attacks or exploit unpatched service flaws."
        )
    elif len(open_ports) > 3:
        risk_level = "MEDIUM"
        security_status = "ELEVATED RISK"
        hack_chance = "MODERATE"
        access_verdict = (
            "ELEVATED RISK: Multiple service ports are exposed to the public network. Attackers can easily access and "
            "fingerprint service versions to exploit known software vulnerabilities."
        )
    elif len(open_ports) > 0:
        risk_level = "LOW"
        security_status = "MODERATE"
        hack_chance = "LOW"
        access_verdict = (
            "MODERATE EXPOSURE: Standard service port(s) detected (such as HTTP/HTTPS). Ensure strict TLS enforcement, "
            "Web Application Firewall (WAF) protection, and regular patching."
        )
    else:
        risk_level = "LOW"
        security_status = "SECURE"
        hack_chance = "MINIMAL"
        access_verdict = (
            "SECURE: Target host is SECURE! All scanned ports are closed or stealth filtered by a firewall. "
            "Zero open service attack vectors were found; unauthorized users cannot easily access this host."
        )

    return {
        "target": clean_target,
        "resolved_ip": resolved_ip,
        "total_scanned": len(ports_to_scan),
        "open_count": len(open_ports),
        "closed_count": len(closed_ports),
        "filtered_count": len(filtered_ports),
        "duration_seconds": scan_duration,
        "risk_level": risk_level,
        "security_status": security_status,
        "hack_chance": hack_chance,
        "access_verdict": access_verdict,
        "results": results,
        "open_ports": open_ports
    }
