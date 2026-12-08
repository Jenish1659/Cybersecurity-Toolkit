import os
import httpx
from typing import Dict, Any, Optional, List

# =============================================================================
# ENTERPRISE PORT THREAT KNOWLEDGE BASE
# Deep threat intelligence, CVE classes, adversary attack vectors, and mitigations
# =============================================================================
PORT_THREAT_KNOWLEDGE_BASE: Dict[int, Dict[str, Any]] = {
    21: {
        "service_name": "FTP (File Transfer Protocol)",
        "protocol_class": "Cleartext File Transfer",
        "severity": "HIGH",
        "attack_surface": "Unencrypted credential transport and legacy file server daemon.",
        "cve_classes": ["CVE-2015-3306 (ProFTPd mod_copy RCE)", "CVE-2011-2523 (vsftpd 2.3.4 Backdoor)", "Anonymous FTP Misconfiguration"],
        "mitre_techniques": ["T1078 (Valid Accounts)", "T1110 (Brute Force)", "T1040 (Network Sniffing)"],
        "hacker_attack_vector": (
            "Adversaries first test for anonymous login access ('anonymous:anonymous' or blank passwords) to discover "
            "writable directories or exposed system backups. If authenticated access is required, attackers run automated "
            "dictionary attacks or sniff cleartext credentials across transit networks. Exploitation of unpatched "
            "FTP daemons allows direct remote command execution with daemon privileges."
        ),
        "hardening_guide": (
            "Decommission legacy cleartext FTP immediately in favor of SFTP (SSH File Transfer Protocol) or FTPS with TLS 1.3. "
            "Disable anonymous access entirely. If FTP must remain, isolate it to a dedicated DMZ VLAN with egress filtering "
            "and strict rate limiting."
        )
    },
    22: {
        "service_name": "SSH (Secure Shell)",
        "protocol_class": "Encrypted Remote Administration",
        "severity": "MEDIUM",
        "attack_surface": "Direct administrative shell exposure to public networks.",
        "cve_classes": ["CVE-2024-6387 (regreSSHion RCE)", "CVE-2023-38408 (OpenSSH Agent PKCS#11 RCE)", "Password Spraying & Credential Stuffing"],
        "mitre_techniques": ["T1021.004 (SSH)", "T1110.001 (Password Guessing)", "T1078 (Valid Accounts)"],
        "hacker_attack_vector": (
            "While SSH encrypts network traffic, exposing port 22 directly to the Internet invites persistent distributed "
            "brute-force botnets and credential stuffing attacks against common usernames (root, admin, deploy, ubuntu). "
            "If weak or default passwords exist, adversaries gain direct interactive bash shell access. Furthermore, unpatched "
            "OpenSSH servers may be vulnerable to race conditions (such as regreSSHion) allowing unauthenticated root RCE."
        ),
        "hardening_guide": (
            "Disable SSH password authentication entirely (`PasswordAuthentication no`) in /etc/ssh/sshd_config and enforce "
            "Ed25519 key-based authentication. Disable direct root login (`PermitRootLogin no`). Implement Fail2ban / CrowdSec "
            "to automatically ban brute-forcing IPs, and change default port 22 or restrict access via VPN/Zero-Trust gateway."
        )
    },
    23: {
        "service_name": "Telnet",
        "protocol_class": "Cleartext Remote Terminal",
        "severity": "CRITICAL",
        "attack_surface": "Unencrypted interactive terminal protocol inherently vulnerable to sniffing and interception.",
        "cve_classes": ["Cleartext Credential Interception", "Default Factory Credential Abuse (Mirai Botnet)", "Buffer Overflow in Legacy Telnet Daemons"],
        "mitre_techniques": ["T1040 (Network Sniffing)", "T1078 (Valid Accounts)", "T1110 (Brute Force)"],
        "hacker_attack_vector": (
            "Telnet transmits all sessions, commands, and passwords in plaintext across the wire. Anyone eavesdropping "
            "on the network path can effortlessly capture administrator credentials. Attackers and automated IoT botnets "
            "(such as Mirai and its variants) actively scan the internet for exposed port 23, attempting default credential sets "
            "to recruit the machine into DDoS botnets or install reverse shells."
        ),
        "hardening_guide": (
            "Immediately shut down the Telnet service daemon (`systemctl disable --now telnet.socket telnet`). Replace with SSHv2. "
            "Block port 23 at all network firewalls with default-drop rules."
        )
    },
    25: {
        "service_name": "SMTP (Simple Mail Transfer Protocol)",
        "protocol_class": "Mail Routing & Transfer",
        "severity": "MEDIUM",
        "attack_surface": "Mail transfer agent exposed to mail spoofing, open relay abuse, and user enumeration.",
        "cve_classes": ["Open Mail Relay Abuse", "CVE-2020-28018 (Exim 21 Nails RCE)", "VRFY/EXPN User Harvesting"],
        "mitre_techniques": ["T1046 (Network Service Discovery)", "T1566 (Phishing)", "T1078 (Valid Accounts)"],
        "hacker_attack_vector": (
            "Adversaries probe SMTP servers for open relay misconfigurations, allowing unauthorized third parties to route "
            "spam and spear-phishing campaigns through your domain IP, destroying domain reputation and causing blacklisting. "
            "Attackers also issue `VRFY` and `EXPN` commands to enumerate legitimate corporate usernames for subsequent credential attacks."
        ),
        "hardening_guide": (
            "Disable open relaying (`smtpd_relay_restrictions`). Disable VRFY/EXPN command processing. Enforce TLS for mail transport "
            "(STARTTLS) and publish strict SPF, DKIM, and DMARC DNS records to prevent sender spoofing."
        )
    },
    53: {
        "service_name": "DNS (Domain Name System)",
        "protocol_class": "Name Resolution & Zone Services",
        "severity": "MEDIUM",
        "attack_surface": "Name server exposed to AXFR zone transfers, amplification DDoS, and cache poisoning.",
        "cve_classes": ["DNS AXFR Zone Transfer Disclosure", "DNS Amplification / Reflection DDoS", "CVE-2020-1350 (SIGRed RCE)"],
        "mitre_techniques": ["T1046 (Network Service Discovery)", "T1498 (Network Denial of Service)"],
        "hacker_attack_vector": (
            "Attackers attempt unrestricted AXFR (DNS Zone Transfer) queries to download the entire internal DNS zone file, "
            "revealing internal hostnames, dev/staging subdomains, internal IP topologies, and hidden servers. Attackers also weaponize "
            "open DNS resolvers for UDP amplification DDoS attacks against external victims."
        ),
        "hardening_guide": (
            "Restrict AXFR zone transfers strictly to authorized secondary nameserver IPs (`allow-transfer { trusted_ips; };`). "
            "Disable open recursion for external queries (`recursion no;`). Implement Response Rate Limiting (RRL)."
        )
    },
    80: {
        "service_name": "HTTP (Hypertext Transfer Protocol)",
        "protocol_class": "Cleartext Web Traffic",
        "severity": "LOW",
        "attack_surface": "Public web server entry point without cryptographic transport security.",
        "cve_classes": ["Cleartext Session Hijacking", "OWASP Top 10 (SQLi, XSS, SSRF)", "Unencrypted Cookie Sniffing"],
        "mitre_techniques": ["T1190 (Exploit Public-Facing Application)", "T1040 (Network Sniffing)"],
        "hacker_attack_vector": (
            "Cleartext HTTP permits man-in-the-middle (MITM) adversaries to inspect web traffic, tamper with responses, "
            "and hijack authentication session cookies. Furthermore, web applications hosted on port 80 are subjected to automated "
            "vulnerability scanners searching for OWASP Top 10 vulnerabilities (SQL Injection, Remote Code Execution, Path Traversal, "
            "and unauthenticated file upload endpoints)."
        ),
        "hardening_guide": (
            "Configure permanent HTTP 301 redirects to HTTPS (port 443). Enforce HSTS (`Strict-Transport-Security`). Deploy a "
            "Web Application Firewall (WAF) to filter malicious payloads, and ensure secure cookie attributes (`Secure`, `HttpOnly`, `SameSite`)."
        )
    },
    110: {
        "service_name": "POP3 (Post Office Protocol v3)",
        "protocol_class": "Cleartext Mail Retrieval",
        "severity": "HIGH",
        "attack_surface": "Unencrypted mail retrieval protocol exposing user mailboxes.",
        "cve_classes": ["Plaintext Credential Sniffing", "POP3 Brute-Force", "Buffer Overflow in Dovecot/Courier"],
        "mitre_techniques": ["T1040 (Network Sniffing)", "T1110 (Brute Force)"],
        "hacker_attack_vector": (
            "Attackers intercept unencrypted POP3 authentication handshakes on the network path to obtain mailbox passwords. "
            "Attackers also run credential spraying to compromise executive mail accounts and extract sensitive corporate communications."
        ),
        "hardening_guide": (
            "Disable cleartext POP3. Enforce POP3S (port 995) over TLS 1.3 or migrate completely to modern authenticated protocols "
            "(OAuth2 / IMAP over SSL)."
        )
    },
    135: {
        "service_name": "Microsoft RPC / EPMAP",
        "protocol_class": "Windows Remote Procedure Call Endpoint Mapper",
        "severity": "CRITICAL",
        "attack_surface": "Direct Windows RPC interface exposed to public or untrusted networks.",
        "cve_classes": ["MS08-067 (Server Service RCE)", "CVE-2022-26809 (RPC Runtime RCE)", "Remote RPC Endpoint Enumeration"],
        "mitre_techniques": ["T1021.002 (SMB/Windows Admin Shares)", "T1046 (Network Service Discovery)", "T1210 (Exploitation of Remote Services)"],
        "hacker_attack_vector": (
            "Port 135 exposes the Microsoft RPC Endpoint Mapper. Threat actors query this service to enumerate registered RPC interfaces, "
            "DCOM endpoints, and active Windows services. Unpatched RPC runtime bugs (e.g. CVE-2022-26809) allow unauthenticated remote attackers "
            "to execute arbitrary code with elevated SYSTEM privileges via crafted RPC packets."
        ),
        "hardening_guide": (
            "Block TCP port 135 at the perimeter firewall and external routers without exception. Ensure all Windows endpoints have installed "
            "current cumulative monthly security updates. Segment domain RPC traffic strictly within secure management subnets."
        )
    },
    139: {
        "service_name": "NetBIOS-SSN",
        "protocol_class": "NetBIOS Session Service",
        "severity": "HIGH",
        "attack_surface": "Legacy Windows NetBIOS protocol for file sharing and name resolution.",
        "cve_classes": ["SMB Relay Attacks", "NetBIOS Name Resolution Poisoning", "Null Session Share Enumeration"],
        "mitre_techniques": ["T1557.001 (LLMNR/NBT-NS Poisoning and Relay)", "T1046 (Network Service Discovery)"],
        "hacker_attack_vector": (
            "Adversaries leverage NetBIOS to perform unauthenticated null-session queries, enumerating domain users, groups, "
            "shares, and password policies. Attackers also execute NetBIOS name resolution poisoning to capture NTLM authentication hashes "
            "and relay them to other network resources to escalate privileges."
        ),
        "hardening_guide": (
            "Disable NetBIOS over TCP/IP in Windows network adapter properties. Block TCP port 139 at "
            "all firewalls and migrate legacy file sharing to SMBv3."
        )
    },
    143: {
        "service_name": "IMAP (Internet Message Access Protocol)",
        "protocol_class": "Cleartext Mail Access",
        "severity": "HIGH",
        "attack_surface": "Unencrypted interactive mailbox synchronization service.",
        "cve_classes": ["Plaintext Credential Harvesting", "IMAP Password Spraying", "CVE-2019-11500 (Dovecot RCE)"],
        "mitre_techniques": ["T1040 (Network Sniffing)", "T1110 (Brute Force)"],
        "hacker_attack_vector": (
            "Unencrypted IMAP exposes email accounts to credential sniffing on public Wi-Fi or transit routers. Attackers exploit "
            "IMAP endpoints to brute force credentials and maintain persistent email exfiltration channels."
        ),
        "hardening_guide": (
            "Disable unencrypted port 143. Transition users to IMAPS (port 993) requiring TLS 1.3 and Multi-Factor Authentication (MFA)."
        )
    },
    443: {
        "service_name": "HTTPS (HTTP Secure)",
        "protocol_class": "TLS Encrypted Web Traffic",
        "severity": "LOW",
        "attack_surface": "Encrypted web application entry point.",
        "cve_classes": ["OWASP Top 10 (SQLi, SSRF, Deserialization)", "Outdated TLS Ciphers / Weak Handshake", "API Broken Object Level Auth (BOLA)"],
        "mitre_techniques": ["T1190 (Exploit Public-Facing Application)", "T1078 (Valid Accounts)"],
        "hacker_attack_vector": (
            "Although the transport layer is encrypted with TLS, hackers focus attacks on the web application itself: probing "
            "for API authentication flaws (BOLA/BFLA), injection vulnerabilities (SQLi, Command Injection), unauthenticated file uploads, "
            "and exploiting vulnerable open-source dependencies (e.g. Log4Shell, Spring4Shell)."
        ),
        "hardening_guide": (
            "Maintain strict TLS configurations (disable TLS 1.0/1.1; enforce TLS 1.2+ with forward secrecy ciphers). Deploy a Next-Gen "
            "Web Application Firewall (WAF) with rate limiting and DDoS mitigation. Audit web application code regularly against OWASP standards."
        )
    },
    445: {
        "service_name": "SMB (Server Message Block)",
        "protocol_class": "Direct Network File Sharing / IPC",
        "severity": "CRITICAL",
        "attack_surface": "Direct Windows file sharing and named pipes exposed without RPC wrapper.",
        "cve_classes": ["CVE-2017-0144 (EternalBlue MS17-010)", "CVE-2020-0796 (SMBGhost)", "NTLM Relay & Coerced Authentication"],
        "mitre_techniques": ["T1210 (Exploitation of Remote Services)", "T1021.002 (SMB/Windows Admin Shares)", "T1486 (Data Encrypted for Impact)"],
        "hacker_attack_vector": (
            "TCP 445 is one of the most heavily targeted ports on the Internet and internal enterprise networks. Threat actors and automated "
            "ransomware worms (WannaCry, NotPetya) scan for exposed SMB services to launch memory corruption exploits (such as EternalBlue or "
            "SMBGhost) achieving unauthenticated remote code execution with NT AUTHORITY\\SYSTEM rights. Attackers also use SMB for lateral movement, "
            "executing administrative commands via PsExec / WMI and encrypting network share files."
        ),
        "hardening_guide": (
            "CRITICAL: Never expose port 445 to the public Internet! Block TCP 445 at edge firewalls. Completely disable legacy SMBv1 on all "
            "hosts (`Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol`). Enforce SMB Signing and SMB Encryption across internal networks."
        )
    },
    1433: {
        "service_name": "Microsoft SQL Server (MSSQL)",
        "protocol_class": "Relational Database Management System",
        "severity": "CRITICAL",
        "attack_surface": "Direct database engine network listener exposed to untrusted clients.",
        "cve_classes": ["xp_cmdshell Remote Command Execution", "sa Account Credential Spraying", "SQL Injection Data Exfiltration"],
        "mitre_techniques": ["T1190 (Exploit Public-Facing Application)", "T1110 (Brute Force)", "T1059 (Command and Scripting Interpreter)", "T1567 (Exfiltration)"],
        "hacker_attack_vector": (
            "Adversaries scan for exposed port 1433 to launch automated brute-force attacks against the default 'sa' (system administrator) "
            "account. Once authenticated, attackers enable extended stored procedures (such as `xp_cmdshell` or `sp_OACreate`) to spawn "
            "interactive PowerShell processes, download malware loaders, dump Active Directory hashes, and exfiltrate entire databases."
        ),
        "hardening_guide": (
            "Never expose MSSQL directly to public subnets. Bind SQL Server to localhost or a private internal VLAN accessible only through "
            "a VPN or jump box. Disable the 'sa' account or rename it with a 25+ character random password. Ensure `xp_cmdshell` is disabled."
        )
    },
    1521: {
        "service_name": "Oracle Database Listener",
        "protocol_class": "Enterprise Relational Database",
        "severity": "CRITICAL",
        "attack_surface": "Oracle TNS listener exposed to remote network commands.",
        "cve_classes": ["Oracle TNS Listener Poisoning", "Default SID/Password Guessing (SYS/SYSTEM)", "PL/SQL Remote Code Execution"],
        "mitre_techniques": ["T1190 (Exploit Public-Facing Application)", "T1110 (Brute Force)", "T1567 (Exfiltration)"],
        "hacker_attack_vector": (
            "Attackers enumerate Oracle SIDs (System Identifiers) using dictionary attacks against the TNS listener. Once valid SIDs are identified, "
            "attackers brute force standard default administrative credentials (e.g., SYSTEM:MANAGER, SYS:CHANGE_ON_INSTALL). Once logged in, attackers "
            "inject malicious Java or PL/SQL packages into the database engine to execute operating system commands."
        ),
        "hardening_guide": (
            "Isolate Oracle databases within protected private database tiers behind firewalls. Change all default passwords. Set up TNS listener "
            "encryption and validate connection origins using `sqlnet.ora` access control directives."
        )
    },
    3306: {
        "service_name": "MySQL Database",
        "protocol_class": "Relational Database Management System",
        "severity": "CRITICAL",
        "attack_surface": "Direct database server socket exposed to external network connections.",
        "cve_classes": ["MySQL User-Defined Function (UDF) Dynamic Library RCE", "Root Credential Brute-Force", "Ransomware Note DB Overwrites"],
        "mitre_techniques": ["T1110 (Brute Force)", "T1190 (Exploit Public-Facing Application)", "T1059 (Command Execution)", "T1486 (Data Encrypted for Impact)"],
        "hacker_attack_vector": (
            "Exposed MySQL ports are continuously scanned by ransomware bots and threat actors. Attackers attempt dictionary attacks against 'root' "
            "or application users. Once authenticated, attackers dump customer databases via `mysqldump` or execute remote commands by compiling and "
            "loading malicious User-Defined Functions (UDF dynamic libraries). Ransomware gangs routinely drop all databases and leave a ransom extortion note."
        ),
        "hardening_guide": (
            "Bind MySQL strictly to `bind-address = 127.0.0.1` in my.cnf so it only accepts local socket connections. Disallow remote root logins "
            "(`DELETE FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1');`). Enforce TLS client certificates for remote replication."
        )
    },
    3389: {
        "service_name": "RDP (Remote Desktop Protocol)",
        "protocol_class": "Graphical Remote Desktop Administration",
        "severity": "CRITICAL",
        "attack_surface": "Direct Windows graphical desktop login interface exposed to the Internet.",
        "cve_classes": ["CVE-2019-0708 (BlueKeep Pre-Auth RCE)", "Distributed RDP Credential Spraying", "Session Hijacking & Ransomware Delivery"],
        "mitre_techniques": ["T1021.001 (Remote Desktop Protocol)", "T1110.003 (Password Spraying)", "T1486 (Data Encrypted for Impact)"],
        "hacker_attack_vector": (
            "RDP is the single #1 initial access vector used by enterprise ransomware syndicates (LockBit, BlackCat, Conti). Attackers use distributed "
            "botnets to spray thousands of passwords against Windows accounts. Unpatched systems are vulnerable to pre-authentication kernel memory "
            "corruption exploits like BlueKeep. Once authenticated, hackers open a full GUI desktop session, disable antivirus/EDR, extract LSASS "
            "credentials with Mimikatz, and deploy ransomware organization-wide."
        ),
        "hardening_guide": (
            "IMMEDIATELY remove port 3389 from public internet exposure. Place RDP behind a Zero-Trust Network Access (ZTNA) solution or an MFA-protected "
            "VPN / RD Gateway. Enforce Network Level Authentication (NLA). Enforce account lockout policies after 5 failed attempts."
        )
    },
    5432: {
        "service_name": "PostgreSQL Database",
        "protocol_class": "Object-Relational Database Management System",
        "severity": "CRITICAL",
        "attack_surface": "Direct database network listener exposed to external traffic.",
        "cve_classes": ["COPY FROM PROGRAM Command Execution RCE", "Weak pg_hba.conf 'trust' Authentication", "Database Exfiltration & Ransom Wipe"],
        "mitre_techniques": ["T1059 (Command and Scripting Interpreter)", "T1110 (Brute Force)", "T1567 (Exfiltration)"],
        "hacker_attack_vector": (
            "Attackers scan for exposed port 5432 and target misconfigured `pg_hba.conf` rules that allow 'trust' or weak password authentication for 'postgres'. "
            "A superuser connection can invoke `COPY ... FROM PROGRAM 'bash -c ...'` to execute arbitrary shell commands directly on the host OS as the 'postgres' "
            "user, establishing reverse shells and pivot points."
        ),
        "hardening_guide": (
            "Set `listen_addresses = 'localhost'` in postgresql.conf. Configure `pg_hba.conf` to require `scram-sha-256` authentication and reject unencrypted "
            "connections. Restrict remote access strictly to application cluster subnets."
        )
    },
    5900: {
        "service_name": "VNC (Virtual Network Computing)",
        "protocol_class": "Remote Framebuffer Desktop Protocol",
        "severity": "CRITICAL",
        "attack_surface": "Direct remote graphical console exposed with weak or absent authentication.",
        "cve_classes": ["VNC Null Authentication Bypass", "Short 8-Character Password Truncation Cracking", "Unencrypted Session Interception"],
        "mitre_techniques": ["T1021.005 (VNC)", "T1110 (Brute Force)", "T1040 (Network Sniffing)"],
        "hacker_attack_vector": (
            "VNC servers frequently suffer from authentication bypass bugs or lack passwords altogether. Legacy VNC authentication truncates passwords "
            "to 8 characters using weak DES encryption, making cracking trivial. Once connected, adversaries view the active user desktop in real time, "
            "hijack the mouse and keyboard, and control the operating system."
        ),
        "hardening_guide": (
            "Never expose VNC to the internet. Tunnel VNC connections strictly through SSH or an encrypted corporate VPN (`vncserver -localhost`). "
            "Use modern remote access solutions with multi-factor authentication."
        )
    },
    6379: {
        "service_name": "Redis In-Memory Key-Value Store",
        "protocol_class": "In-Memory NoSQL Datastore & Cache",
        "severity": "CRITICAL",
        "attack_surface": "High-performance key-value database designed for trusted internal networks without default authentication.",
        "cve_classes": ["Unauthenticated CONFIG SET Cron/SSH Overwrite RCE", "CVE-2022-0543 (Redis Lua Sandbox Escape RCE)", "Cryptominer Botnet Recruitment"],
        "mitre_techniques": ["T1190 (Exploit Public-Facing Application)", "T1078 (Valid Accounts)", "T1059 (Command Execution)", "T1496 (Resource Hijacking)"],
        "hacker_attack_vector": (
            "By default, Redis binds to all interfaces without requiring a password. Attackers connect to unauthenticated Redis instances and issue "
            "`CONFIG SET dir /root/.ssh` and `CONFIG SET dbfilename authorized_keys` to write their own public SSH key directly into the root user's "
            "directory, achieving immediate root shell access via SSH. Alternatively, attackers write malicious crontab files into `/var/spool/cron` "
            "to execute reverse shell scripts or deploy XMRig cryptominers."
        ),
        "hardening_guide": (
            "CRITICAL: Bind Redis strictly to 127.0.0.1 in redis.conf (`bind 127.0.0.1 ::1`). Enable Redis protected-mode (`protected-mode yes`). "
            "Set a strong password with `requirepass <64_char_secret>`. Rename or disable dangerous commands (`rename-command CONFIG ''`, "
            "`rename-command FLUSHALL ''`, `rename-command EVAL ''`)."
        )
    },
    8080: {
        "service_name": "HTTP-Alt / Tomcat / Jenkins / Proxy",
        "protocol_class": "Alternative Web Application & Management Port",
        "severity": "HIGH",
        "attack_surface": "Frequently hosts unhardened administrative consoles, CI/CD pipelines, or microservices.",
        "cve_classes": ["Tomcat Manager Default Credentials WAR Upload RCE", "Jenkins Unauthenticated Script Console RCE", "Spring4Shell (CVE-2022-22965)"],
        "mitre_techniques": ["T1190 (Exploit Public-Facing Application)", "T1078 (Valid Accounts)", "T1059 (Command Execution)"],
        "hacker_attack_vector": (
            "Port 8080 often hosts backend administrative dashboards (Apache Tomcat, Jenkins, Spring Boot apps) that bypass standard perimeter WAFs. "
            "Attackers test default credentials (e.g. tomcat:s3cret, admin:admin) on Tomcat Web Application Manager to upload malicious .WAR webshells "
            "that execute arbitrary commands. Unprotected Jenkins consoles allow instant Groovy script execution with host OS privileges."
        ),
        "hardening_guide": (
            "Remove administrative consoles from public access. Place application servers behind an authenticated reverse proxy (Nginx/Traefik). "
            "Enforce SSO/MFA and patch all Java application frameworks."
        )
    },
    8443: {
        "service_name": "HTTPS-Alt / Admin SSL Console",
        "protocol_class": "Alternative Encrypted Web & Management Service",
        "severity": "MEDIUM",
        "attack_surface": "Commonly hosts management consoles (firewalls, hypervisors, server appliances).",
        "cve_classes": ["Administrative Portal Auth Bypass", "Outdated Embedded Appliance Firmware CVEs", "API Insecure Direct Object Reference"],
        "mitre_techniques": ["T1190 (Exploit Public-Facing Application)", "T1078 (Valid Accounts)"],
        "hacker_attack_vector": (
            "Port 8443 is typically designated for firewall web interfaces, virtualization dashboards (ESXi/Proxmox), or appliance consoles. "
            "Hackers probe for exposed firmware vulnerabilities, authentication bypasses, or default manufacturer passwords to take full control "
            "of network infrastructure hardware."
        ),
        "hardening_guide": (
            "Restrict access to administrative consoles to dedicated management VLANs. Disallow direct internet routing to port 8443. Keep appliance "
            "firmware updated to the latest security releases."
        )
    },
    9200: {
        "service_name": "Elasticsearch REST API",
        "protocol_class": "Distributed Search & Analytics Engine",
        "severity": "CRITICAL",
        "attack_surface": "Full HTTP REST API allowing arbitrary data indexing, querying, and snapshot execution.",
        "cve_classes": ["Unauthenticated Cluster Index Exfiltration", "CVE-2015-1427 / CVE-2014-3120 (Groovy MVEL RCE)", "Elasticsearch Ransom Note Deletion"],
        "mitre_techniques": ["T1190 (Exploit Public-Facing Application)", "T1567 (Exfiltration)", "T1486 (Data Encrypted for Impact)"],
        "hacker_attack_vector": (
            "When exposed without Elastic Security (X-Pack) authentication, anyone sending HTTP GET / POST requests can query, download, or "
            "permanently delete every indexed document in the cluster (`DELETE /_all`). Automated ransomware scrapers regularly dump enterprise "
            "logs, customer records, and PII, replace indices with a ransom note demanding Bitcoin, and threaten public data disclosure."
        ),
        "hardening_guide": (
            "Bind Elasticsearch to localhost or private cluster IPs (`network.host: 127.0.0.1` or internal IP). Enable X-Pack security with TLS "
            "and user authentication (`xpack.security.enabled: true`). Never expose port 9200 to external networks."
        )
    },
    27017: {
        "service_name": "MongoDB Database",
        "protocol_class": "Document-Oriented NoSQL Database",
        "severity": "CRITICAL",
        "attack_surface": "Direct NoSQL database port commonly left without authentication enabled.",
        "cve_classes": ["Unauthenticated Database Dump & Ransom Wipe", "MongoDB Injection", "Sensitive Customer PII Exfiltration"],
        "mitre_techniques": ["T1190 (Exploit Public-Facing Application)", "T1567 (Exfiltration)", "T1486 (Data Encrypted for Impact)"],
        "hacker_attack_vector": (
            "Default MongoDB installations historically listened on all interfaces without authentication. Automated threat actors search for "
            "port 27017, connect via standard mongo client without credentials, run `show dbs`, dump all collections containing user records, "
            "financial data, and credentials, drop all databases, and insert a single collection named 'README_TO_RECOVER' demanding cryptocurrency."
        ),
        "hardening_guide": (
            "Enable MongoDB authentication (`security.authorization: enabled` in mongod.conf). Bind strictly to internal interfaces (`net.bindIp: 127.0.0.1`). "
            "Enable TLS/SSL encryption for all client-to-server traffic."
        )
    }
}

def build_adversary_attack_pathway(
    open_ports: List[Dict[str, Any]],
    risk_level: str,
    target: str
) -> List[Dict[str, Any]]:
    """
    Constructs an enterprise-grade 5-stage Adversary Attack Pathway showing
    how threat actors systematically discover, exploit, elevate, move laterally,
    and impact the target host.
    """
    port_nums = [p.get("port") for p in open_ports if isinstance(p, dict) and "port" in p]
    critical_ports = [p for p in port_nums if p in (21, 23, 135, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 9200, 27017)]
    web_ports = [p for p in port_nums if p in (80, 443, 8080, 8443, 8000, 8888)]
    ssh_ports = [p for p in port_nums if p == 22]

    if not open_ports:
        return [
            {
                "stage_number": 1,
                "stage_name": "Reconnaissance & Mass Scanning",
                "mitre_id": "T1046",
                "technique": "Network Service Discovery",
                "adversary_actions": (
                    f"Threat actors and botnets scan {target} across TCP ports. All probe packets are silently dropped "
                    "or rejected by perimeter firewalls. No responsive listeners are exposed."
                ),
                "exploited_ports": [],
                "defense_countermeasure": "Maintain stateful packet inspection and default-deny ingress filtering."
            },
            {
                "stage_number": 2,
                "stage_name": "Service Fingerprinting & CVE Correlation",
                "mitre_id": "T1046",
                "technique": "Service Identification Blocked",
                "adversary_actions": (
                    "Adversaries cannot grab any service banners or software version strings. Automated CVE mapping engines "
                    "find zero exposed software interfaces to target."
                ),
                "exploited_ports": [],
                "defense_countermeasure": "Keep stealth firewall configuration active to prevent TCP RST leakage."
            },
            {
                "stage_number": 3,
                "stage_name": "Initial Foothold & Breach Vector",
                "mitre_id": "T1190",
                "technique": "Intrusion Vector Precluded",
                "adversary_actions": (
                    "With zero open service endpoints, external adversaries cannot establish an initial remote shell, "
                    "execute exploit code, or conduct password brute-forcing over the network."
                ),
                "exploited_ports": [],
                "defense_countermeasure": "Ensure host endpoint protection (EDR) and audit logs are monitored for probe spikes."
            },
            {
                "stage_number": 4,
                "stage_name": "Privilege Escalation & Lateral Movement",
                "mitre_id": "T1021",
                "technique": "Lateral Movement Prevented",
                "adversary_actions": (
                    "Since no breach vector exists from the external perimeter, threat actors cannot pivot into adjacent "
                    "internal subnets or access administrative tokens on this host."
                ),
                "exploited_ports": [],
                "defense_countermeasure": "Apply zero-trust network micro-segmentation across internal VLANs."
            },
            {
                "stage_number": 5,
                "stage_name": "Impact: Data Exfiltration & Ransomware",
                "mitre_id": "T1486",
                "technique": "Target Resiliency Confirmed",
                "adversary_actions": (
                    "The target host completely resists remote compromise. Chances to get hacked via external network services "
                    "are MINIMAL. Host data assets remain secure and protected."
                ),
                "exploited_ports": [],
                "defense_countermeasure": "Conduct recurring automated red-team scans and maintain immutable offline backups."
            }
        ]

    # STAGE 3 Breach Vector Customization based on actual open ports
    if critical_ports:
        breach_ports = critical_ports
        target_p = critical_ports[0]
        meta = PORT_THREAT_KNOWLEDGE_BASE.get(target_p, {})
        service_name = meta.get("service_name", f"TCP Port {target_p}")
        stage3_actions = (
            f"CRITICAL BREACH VECTOR: Adversaries exploit exposed service {service_name} (port {target_p}). "
            f"{meta.get('hacker_attack_vector', 'Attackers conduct automated credential spraying or trigger memory-corruption exploits.')}"
        )
        stage3_technique = meta.get("mitre_techniques", ["T1190 (Exploit Public-Facing Application)"])[0]
        stage3_mitre_id = stage3_technique.split()[0]
    elif web_ports:
        breach_ports = web_ports
        stage3_actions = (
            f"Adversaries focus exploitation on exposed web services (ports {web_ports}). Using automated scanners "
            "(Burp Suite, Nuclei, Nikto), attackers probe application parameters for OWASP Top 10 vulnerabilities "
            "(SQL Injection, Server-Side Request Forgery, unauthenticated file upload webshells, or deserialization flaws) "
            "to establish an interactive web shell."
        )
        stage3_mitre_id = "T1190"
        stage3_technique = "Exploit Public-Facing Application (Web Flaws / Injection)"
    elif ssh_ports:
        breach_ports = [22]
        stage3_actions = (
            "Adversaries launch distributed brute-force dictionary attacks against SSH (port 22) targeting common accounts "
            "(root, admin, deploy). If valid credentials are found or unpatched race conditions exist, attackers establish "
            "an interactive encrypted remote shell session."
        )
        stage3_mitre_id = "T1110.001"
        stage3_technique = "Password Guessing & Brute Force"
    else:
        breach_ports = port_nums[:3]
        stage3_actions = (
            f"Adversaries probe exposed non-standard service ports {breach_ports} using custom protocol fuzzing and crafted packets "
            "to trigger buffer overflows, unhandled exceptions, or unauthenticated administrative commands."
        )
        stage3_mitre_id = "T1190"
        stage3_technique = "Exploitation of Exposed Custom Network Services"

    return [
        {
            "stage_number": 1,
            "stage_name": "Reconnaissance & Mass Scanning",
            "mitre_id": "T1046",
            "technique": "Network Service Discovery",
            "adversary_actions": (
                f"Threat actors utilize automated reconnaissance engines (Masscan, Nmap SYN-scan, Shodan, Censys) to rapidly discover "
                f"live hosts across target CIDR blocks. Probes detected {len(open_ports)} exposed TCP port(s) on {target}: {port_nums}. "
                "The target is immediately flagged in adversary targeting databases as an exposed attack surface."
            ),
            "exploited_ports": port_nums,
            "defense_countermeasure": "Deploy perimeter intrusion prevention (IPS) and rate-limit unsolicited TCP SYN connection sweeps."
        },
        {
            "stage_number": 2,
            "stage_name": "Service Fingerprinting & CVE Correlation",
            "mitre_id": "T1190",
            "technique": "Service & Vulnerability Correlation",
            "adversary_actions": (
                f"Attackers initiate active banner grabbing and TLS handshake probing across open ports {port_nums}. "
                "Daemon versions, OS signatures, and software headers are harvested and cross-referenced against the National Vulnerability "
                "Database (NVD), Exploit-DB, and Metasploit modules to isolate exploitable CVEs."
            ),
            "exploited_ports": port_nums,
            "defense_countermeasure": "Strip verbose service banners; enforce strict zero-day patch management SLAs."
        },
        {
            "stage_number": 3,
            "stage_name": "Initial Foothold & Breach Vector",
            "mitre_id": stage3_mitre_id,
            "technique": stage3_technique,
            "adversary_actions": stage3_actions,
            "exploited_ports": breach_ports,
            "defense_countermeasure": (
                "Bind sensitive database and administrative services strictly to localhost (127.0.0.1) or behind an MFA-enforced VPN gateway."
            )
        },
        {
            "stage_number": 4,
            "stage_name": "Privilege Escalation & Lateral Movement",
            "mitre_id": "T1068",
            "technique": "Exploitation for Privilege Escalation & Lateral Pivoting (T1021)",
            "adversary_actions": (
                "Once an initial foothold is established, threat actors execute local discovery commands (whoami, id, net user, uname -a). "
                "They target local privilege escalation flaws (kernel exploits, unquoted service paths, sudo misconfigurations) to gain "
                "root or NT AUTHORITY\\SYSTEM privileges. With elevated rights, adversaries dump LSASS memory / /etc/shadow and pivot "
                "laterally across the subnet via SMB/SSH/WMI."
            ),
            "exploited_ports": [p for p in (22, 135, 445, 3389) if p in port_nums] or port_nums[:2],
            "defense_countermeasure": "Enforce principle of least privilege, deploy EDR with behavioral blocking, and isolate subnets."
        },
        {
            "stage_number": 5,
            "stage_name": "Impact: Data Exfiltration & Ransomware",
            "mitre_id": "T1486",
            "technique": "Data Encrypted for Impact & Exfiltration Over C2 (T1567)",
            "adversary_actions": (
                "Adversaries collect intellectual property, database dumps, and credential vaults into encrypted staging archives (.7z). "
                "Data is exfiltrated to adversary-controlled cloud infrastructure via DNS/HTTPS tunnels. Finally, threat actors disable "
                "local volume shadow copies (vssadmin delete shadows /all), terminate database processes, and deploy ransomware binaries "
                "to encrypt host storage, leaving extortion notes."
            ),
            "exploited_ports": port_nums,
            "defense_countermeasure": "Maintain immutable off-site backups, configure DLP egress filtering, and test incident recovery playbooks."
        }
    ]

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
    analysis: Dict[str, Any] = {
        "engine": "Enterprise AI Threat Intelligence & Attack Pathway Engine",
        "module": module_type,
        "executive_summary": "",
        "threat_assessment": "",
        "potential_impact": "",
        "risk_level": "LOW",
        "actionable_recommendations": [],
        "attack_pathway": [],
        "port_threat_profiles": [],
        "mitre_attack_mapping": []
    }

    if module_type == "port_scanner":
        open_ports = raw_data.get("open_ports", [])
        target = raw_data.get("target", "Target Host")
        port_numbers = [p["port"] for p in open_ports if isinstance(p, dict) and "port" in p]
        
        # Build Port Threat Profiles for all open ports
        port_profiles = []
        mitre_set = set()

        for op in open_ports:
            p_num = op.get("port")
            p_banner = op.get("banner", "")
            if p_num in PORT_THREAT_KNOWLEDGE_BASE:
                kb_entry = PORT_THREAT_KNOWLEDGE_BASE[p_num]
                profile = {
                    "port": p_num,
                    "service_name": kb_entry["service_name"],
                    "protocol_class": kb_entry["protocol_class"],
                    "severity": kb_entry["severity"],
                    "banner": p_banner,
                    "attack_surface": kb_entry["attack_surface"],
                    "cve_classes": kb_entry["cve_classes"],
                    "mitre_techniques": kb_entry["mitre_techniques"],
                    "hacker_attack_vector": kb_entry["hacker_attack_vector"],
                    "hardening_guide": kb_entry["hardening_guide"]
                }
                for t in kb_entry["mitre_techniques"]:
                    mitre_set.add(t)
            else:
                s_name = op.get("service", f"Port {p_num}")
                profile = {
                    "port": p_num,
                    "service_name": s_name,
                    "protocol_class": "Custom / Unclassified TCP Listener",
                    "severity": "MEDIUM",
                    "banner": p_banner,
                    "attack_surface": f"Non-standard TCP port {p_num} exposed directly to the network.",
                    "cve_classes": ["Service-Specific Buffer Overflow", "Unauthorized Protocol Interaction", "Information Disclosure"],
                    "mitre_techniques": ["T1046 (Network Service Discovery)", "T1190 (Exploit Public-Facing Application)"],
                    "hacker_attack_vector": (
                        f"Adversaries probe port {p_num} with automated fuzzer suites to determine daemon identity, "
                        "search for unpatched zero-day vulnerabilities, or exploit unauthenticated command endpoints."
                    ),
                    "hardening_guide": (
                        f"Verify necessity of exposed port {p_num}. Restrict access via perimeter firewall or bind service to localhost."
                    )
                }
                mitre_set.add("T1046 (Network Service Discovery)")
                mitre_set.add("T1190 (Exploit Public-Facing Application)")
            port_profiles.append(profile)

        # Build Adversary Attack Pathway
        analysis["port_threat_profiles"] = port_profiles
        
        if not open_ports:
            analysis["risk_level"] = "LOW"
            analysis["executive_summary"] = "SECURE: Port scan completed with zero exposed TCP services on scanned targets."
            analysis["threat_assessment"] = (
                "The target host is completely SECURE. All probed ports are closed or stealth filtered by perimeter firewalls. "
                "Unauthorized users or threat actors cannot easily access this host, and chances to get hacked are MINIMAL."
            )
            analysis["potential_impact"] = "Zero direct network service exposure. System is protected against unauthenticated network intrusions."
            analysis["actionable_recommendations"] = [
                "Maintain strict default-deny firewall ingress rules.",
                "Schedule periodic external vulnerability scans to verify no accidental port exposure.",
                "Keep perimeter network firewalls and host-based iptables/Windows Firewall active."
            ]
            pathway = build_adversary_attack_pathway([], "LOW", target)
            analysis["attack_pathway"] = pathway
            analysis["mitre_attack_mapping"] = ["T1046 (Network Service Discovery)", "T1190 (Exploit Public-Facing Application)", "T1021 (Remote Services)"]
        else:
            risky_ports = [p for p in port_numbers if p in (21, 23, 135, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 9200, 27017)]
            web_ports = [p for p in port_numbers if p in (80, 443, 8080, 8443, 8000)]
            ssh_ports = [p for p in port_numbers if p == 22]
            
            if risky_ports:
                analysis["risk_level"] = "CRITICAL"
                analysis["executive_summary"] = (
                    f"CRITICAL VULNERABILITY DETECTED: Very high chances to get hacked! Detected {len(open_ports)} exposed TCP port(s), "
                    f"including highly dangerous service ports {risky_ports}."
                )
                analysis["threat_assessment"] = (
                    f"CRITICAL EXPOSURE: High chances to get hacked! Anyone on the network can easily access or probe ports {risky_ports} "
                    f"(such as database engines, remote desktop, legacy FTP/Telnet, or unauthenticated datastores). "
                    "Exposing these services directly invites automated credential spraying, ransomware exploitation (e.g., WannaCry, BlueKeep), "
                    "and unauthenticated remote code execution (RCE)."
                )
                analysis["potential_impact"] = (
                    "CRITICAL: Anyone can easily access administrative or database endpoints, leading to full host compromise, "
                    "instant data breaches, ransomware encryption, or lateral network propagation."
                )
                analysis["actionable_recommendations"] = [
                    f"IMMEDIATELY terminate public routing or block firewall access to critical ports {risky_ports}.",
                    "Bind all database (MySQL, PostgreSQL, MSSQL, Redis, MongoDB) and cache services strictly to localhost (127.0.0.1).",
                    "Place remote administration protocols (RDP, VNC, SSH) behind a Zero-Trust gateway or multi-factor authenticated VPN.",
                    "Disable legacy cleartext protocols (Telnet 23, FTP 21) permanently in favor of SSH and SFTP.",
                    "Audit server authentication logs for signs of ongoing brute-force attacks from scanning botnets."
                ]
            elif web_ports or ssh_ports:
                analysis["risk_level"] = "LOW" if len(open_ports) <= 2 else "MEDIUM"
                analysis["executive_summary"] = (
                    f"MODERATE EXPOSURE: Detected {len(open_ports)} standard public service port(s) {port_numbers} on target {target}."
                )
                analysis["threat_assessment"] = (
                    "Standard web and management services are reachable. Verify that application logic is hardened against "
                    "OWASP Top 10 vulnerabilities (SQLi, XSS, SSRF) and that management services require cryptographic key authentication."
                )
                analysis["potential_impact"] = (
                    "Web application attack surface exposure depending on underlying web frameworks, APIs, and CMS components."
                )
                analysis["actionable_recommendations"] = [
                    "Deploy a Next-Generation Web Application Firewall (WAF) in front of HTTP/HTTPS services.",
                    "Enforce strict SSH key-based authentication and disable password logins on port 22.",
                    "Install Fail2ban / CrowdSec to automatically ban IP addresses executing automated web or SSH brute-force probes.",
                    "Verify SSL/TLS certificates and enforce HTTP Strict Transport Security (HSTS)."
                ]
            else:
                analysis["risk_level"] = "MEDIUM"
                analysis["executive_summary"] = f"ELEVATED RISK: Detected {len(open_ports)} exposed non-standard port(s) on target {target}."
                analysis["threat_assessment"] = (
                    "Non-standard network services are open. Attackers can easily access and fingerprint service banners "
                    "to locate unpatched vulnerabilities or misconfigured authentication mechanisms."
                )
                analysis["potential_impact"] = "Moderate risk of unauthorized service probing, banner reconnaissance, and protocol fuzzing."
                analysis["actionable_recommendations"] = [
                    "Audit open ports to verify that only strictly required business services are exposed.",
                    "Close unused ports and apply strict firewall filtering rules.",
                    "Isolate non-standard service daemons within unprivileged containers or VMs."
                ]

            pathway = build_adversary_attack_pathway(open_ports, analysis["risk_level"], target)
            analysis["attack_pathway"] = pathway
            
            for step in pathway:
                m_id = step.get("mitre_id")
                tech = step.get("technique")
                if m_id and tech:
                    mitre_set.add(f"{m_id} ({tech})")

            analysis["mitre_attack_mapping"] = sorted(list(mitre_set))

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
            analysis["mitre_attack_mapping"] = [
                "T1110 (Brute Force / Credential Stuffing)",
                "T1190 (Exploit Public-Facing Application - SQLi/CmdI)",
                "T1078 (Valid Accounts)",
                "T1567 (Exfiltration Over Web Service)"
            ]
        elif overall_severity == "MEDIUM":
            analysis["executive_summary"] = "Log analysis detected automated security scanner probes and sensitive file discovery attempts."
            analysis["threat_assessment"] = "Reconnaissance activity observed (e.g. searching for .env, .git, or CMS admin panels). Scanners are profiling your infrastructure for known CVEs."
            analysis["potential_impact"] = "Information disclosure if sensitive configuration files or backup archives are exposed to public web roots."
            analysis["actionable_recommendations"] = [
                "Ensure web server configuration denies access to hidden dot-files (e.g., .env, .git, .htaccess).",
                "Configure honeypot / fail2ban jails to auto-drop IP addresses probing non-existent admin endpoints."
            ]
            analysis["mitre_attack_mapping"] = [
                "T1046 (Network Service Discovery)",
                "T1595.002 (Active Scanning - Vulnerability Scanning)"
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
            analysis["mitre_attack_mapping"] = [
                "T1189 (Drive-by Compromise)",
                "T1557 (Adversary-in-the-Middle)",
                "T1056.002 (GUI Input Capture / Clickjacking)"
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
            analysis["mitre_attack_mapping"] = [
                "T1110.001 (Password Guessing)",
                "T1110.002 (Password Cracking)",
                "T1078 (Valid Accounts)"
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
            analysis["mitre_attack_mapping"] = [
                "T1565.001 (Data Manipulation - Stored Data)",
                "T1195.002 (Supply Chain Compromise)"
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

