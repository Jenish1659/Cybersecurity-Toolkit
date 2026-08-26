import socket
import ipaddress
import httpx
from typing import Dict, Any, List

def analyze_ip_address(query_target: str) -> Dict[str, Any]:
    """
    Performs comprehensive IP analysis, reverse DNS, and Geo/ASN lookup.
    """
    target = query_target.strip().replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
    if not target:
        raise ValueError("Please provide a valid IP address or domain name.")

    is_domain = False
    resolved_ips: List[str] = []
    primary_ip = target

    # Check if target is directly an IP or a domain name
    try:
        ip_obj = ipaddress.ip_address(target)
        primary_ip = str(ip_obj)
        resolved_ips = [primary_ip]
    except ValueError:
        # It's a hostname/domain -> resolve it
        is_domain = True
        try:
            addr_info = socket.getaddrinfo(target, None)
            for item in addr_info:
                ip_found = item[4][0]
                if ip_found not in resolved_ips:
                    resolved_ips.append(ip_found)
            if not resolved_ips:
                raise ValueError(f"Could not resolve domain: {target}")
            primary_ip = resolved_ips[0]
            ip_obj = ipaddress.ip_address(primary_ip)
        except Exception as e:
            raise ValueError(f"Failed to resolve '{target}': {str(e)}")

    # Classify IP
    version = f"IPv{ip_obj.version}"
    is_private = ip_obj.is_private
    is_loopback = ip_obj.is_loopback
    is_multicast = ip_obj.is_multicast
    is_reserved = ip_obj.is_reserved
    is_global = ip_obj.is_global

    ip_type = "Public (Global)"
    if is_loopback:
        ip_type = "Loopback (Localhost)"
    elif is_private:
        ip_type = "Private (RFC 1918 / Local Network)"
    elif is_multicast:
        ip_type = "Multicast"
    elif is_reserved:
        ip_type = "Reserved / Bogon"

    # Reverse DNS Lookup
    hostname = None
    try:
        host_info = socket.gethostbyaddr(primary_ip)
        hostname = host_info[0]
    except Exception:
        hostname = "No PTR / Reverse DNS record found"

    # GeoIP / ASN Enrichment (for public global IPs)
    geo_data = {
        "country": "Internal / Local Network" if is_private or is_loopback else "Unknown",
        "country_code": "LOC" if is_private or is_loopback else "N/A",
        "region": "N/A",
        "city": "N/A",
        "isp": "Local Network" if is_private or is_loopback else "Unknown",
        "org": "N/A",
        "asn": "N/A",
        "latitude": None,
        "longitude": None,
        "timezone": "Local" if is_private else "Unknown"
    }

    if is_global and not is_private and not is_loopback:
        try:
            with httpx.Client(timeout=3.0) as client:
                res = client.get(f"http://ip-api.com/json/{primary_ip}?fields=status,message,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as")
                if res.status_code == 200:
                    data = res.json()
                    if data.get("status") == "success":
                        geo_data = {
                            "country": data.get("country", "Unknown"),
                            "country_code": data.get("countryCode", "N/A"),
                            "region": data.get("regionName", "N/A"),
                            "city": data.get("city", "N/A"),
                            "isp": data.get("isp", "Unknown"),
                            "org": data.get("org", "N/A"),
                            "asn": data.get("as", "N/A"),
                            "latitude": data.get("lat"),
                            "longitude": data.get("lon"),
                            "timezone": data.get("timezone", "Unknown")
                        }
        except Exception:
            # Fallback gracefully if offline or rate limited
            pass

    return {
        "query": query_target,
        "is_domain": is_domain,
        "domain_name": target if is_domain else None,
        "primary_ip": primary_ip,
        "resolved_ips": resolved_ips,
        "version": version,
        "ip_type": ip_type,
        "is_private": is_private,
        "is_loopback": is_loopback,
        "is_global": is_global,
        "hostname_ptr": hostname,
        "geo": geo_data
    }
