import json
import html
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List

TOOL_DISPLAY_NAMES = {
    "PORT_SCANNER": "Network Port Scanner & Reconnaissance",
    "FILE_HASHER": "Cryptographic File Hasher & FIM",
    "PASSWORD_AUDITOR": "Zero-Storage Password Strength Auditor",
    "IP_INFO": "IP Intelligence & Threat Geolocation",
    "HEADER_CHECKER": "HTTP Security Headers Auditor",
    "LOG_ANALYZER": "Log Threat Analyzer & Anomaly Detection",
    "port_scanner": "Network Port Scanner & Reconnaissance",
    "file_hasher": "Cryptographic File Hasher & FIM",
    "password_checker": "Zero-Storage Password Strength Auditor",
    "password_auditor": "Zero-Storage Password Strength Auditor",
    "ipinfo": "IP Intelligence & Threat Geolocation",
    "header_checker": "HTTP Security Headers Auditor",
    "log_analyzer": "Log Threat Analyzer & Anomaly Detection"
}

TOOL_ICONS = {
    "PORT_SCANNER": "🔎",
    "FILE_HASHER": "🔐",
    "PASSWORD_AUDITOR": "🔑",
    "IP_INFO": "🌐",
    "HEADER_CHECKER": "🛡️",
    "LOG_ANALYZER": "📄",
    "port_scanner": "🔎",
    "file_hasher": "🔐",
    "password_checker": "🔑",
    "password_auditor": "🔑",
    "ipinfo": "🌐",
    "header_checker": "🛡️",
    "log_analyzer": "📄"
}

RISK_COLORS = {
    "CRITICAL": "#ff3b5c",
    "HIGH": "#ff6b4a",
    "MEDIUM": "#ffb300",
    "LOW": "#00e676",
    "INFO": "#00d2ff",
    "CLEAN": "#00ff9d"
}

def normalize_tool_name(tool_type: str) -> str:
    return tool_type.upper().replace("-", "_")

def get_risk_badge_html(risk_level: str) -> str:
    risk_upper = (risk_level or "INFO").upper()
    color = RISK_COLORS.get(risk_upper, "#00d2ff")
    return f'<span style="display:inline-block;padding:4px 12px;border-radius:4px;font-weight:700;font-size:0.85rem;background:{color}22;color:{color};border:1px solid {color}66;">{html.escape(risk_upper)}</span>'

# =============================================================================
# HTML REPORT GENERATOR
# =============================================================================

def generate_html_report(record: Dict[str, Any]) -> str:
    """Generates an executive and technical HTML report with printable PDF styling."""
    tool_type = record.get("tool_type", "UNKNOWN_TOOL")
    target = record.get("target", "N/A")
    summary = record.get("summary", "No summary available.")
    status = record.get("status", "COMPLETED")
    risk_level = record.get("risk_level", "INFO").upper()
    created_at = record.get("created_at", datetime.now(timezone.utc).isoformat())
    record_id = record.get("id", "LIVE-SCAN")
    details = record.get("details", {})
    ai_analysis = details.get("ai_analysis") or {}

    tool_display = TOOL_DISPLAY_NAMES.get(tool_type, tool_type.replace("_", " ").title())
    tool_icon = TOOL_ICONS.get(tool_type, "🛡️")

    # Format timestamp nicely
    try:
        dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
        formatted_date = dt.strftime("%B %d, %Y - %H:%M:%S UTC")
    except Exception:
        formatted_date = str(created_at)

    # Tool specific technical content block
    tech_details_html = _render_tool_technical_html(tool_type, details)

    # AI Reasoning / Recommendations block
    ai_html = _render_ai_section_html(ai_analysis)

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Security Audit Report - {html.escape(tool_display)} ({html.escape(str(target))})</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;700&display=swap" rel="stylesheet">
  <style>
    :root {{
      --bg-primary: #0a0e17;
      --bg-card: #111827;
      --bg-card-alt: #1a2234;
      --border-color: #243049;
      --text-main: #e2e8f0;
      --text-muted: #94a3b8;
      --accent-cyan: #00d2ff;
      --accent-green: #00ff9d;
      --accent-red: #ff3b5c;
      --accent-amber: #ffb300;
    }}
    * {{
      box-sizing: border-box;
      margin: 0;
      padding: 0;
    }}
    body {{
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
      background-color: var(--bg-primary);
      color: var(--text-main);
      line-height: 1.6;
      padding: 2.5rem 1.5rem;
    }}
    .report-container {{
      max-width: 960px;
      margin: 0 auto;
      background: var(--bg-card);
      border: 1px solid var(--border-color);
      border-radius: 12px;
      padding: 2.5rem;
      box-shadow: 0 20px 40px rgba(0, 0, 0, 0.5);
    }}
    .report-header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      border-bottom: 2px solid var(--border-color);
      padding-bottom: 1.5rem;
      margin-bottom: 2rem;
    }}
    .report-title-area h1 {{
      font-size: 1.6rem;
      font-weight: 800;
      color: #fff;
      display: flex;
      align-items: center;
      gap: 10px;
      letter-spacing: -0.5px;
    }}
    .report-title-area p {{
      color: var(--text-muted);
      font-size: 0.85rem;
      margin-top: 4px;
      text-transform: uppercase;
      letter-spacing: 1px;
    }}
    .report-meta-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 1rem;
      background: var(--bg-card-alt);
      border: 1px solid var(--border-color);
      border-radius: 8px;
      padding: 1.25rem;
      margin-bottom: 2rem;
    }}
    .meta-item {{
      display: flex;
      flex-direction: column;
      gap: 4px;
    }}
    .meta-label {{
      font-size: 0.75rem;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.5px;
      font-weight: 600;
    }}
    .meta-value {{
      font-size: 0.95rem;
      color: #fff;
      font-weight: 600;
      font-family: 'JetBrains Mono', monospace;
      word-break: break-all;
    }}
    .section-card {{
      margin-bottom: 2rem;
    }}
    .section-title {{
      font-size: 1.15rem;
      font-weight: 700;
      color: #fff;
      border-bottom: 1px solid var(--border-color);
      padding-bottom: 0.5rem;
      margin-bottom: 1rem;
      display: flex;
      align-items: center;
      gap: 8px;
    }}
    .tech-table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.85rem;
      margin-top: 0.75rem;
    }}
    .tech-table th {{
      text-align: left;
      padding: 10px 12px;
      background: #141c2e;
      color: var(--accent-cyan);
      border-bottom: 1px solid var(--border-color);
      font-weight: 600;
    }}
    .tech-table td {{
      padding: 10px 12px;
      border-bottom: 1px solid #1c273e;
      font-family: 'JetBrains Mono', monospace;
    }}
    .tech-table tr:hover td {{
      background: rgba(255, 255, 255, 0.02);
    }}
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 4px;
      font-size: 0.75rem;
      font-weight: 700;
    }}
    .badge-open, .badge-verified, .badge-present {{
      background: rgba(0, 255, 157, 0.15);
      color: var(--accent-green);
      border: 1px solid rgba(0, 255, 157, 0.4);
    }}
    .badge-closed, .badge-weak {{
      background: rgba(255, 179, 0, 0.15);
      color: var(--accent-amber);
      border: 1px solid rgba(255, 179, 0, 0.4);
    }}
    .badge-critical, .badge-mismatch, .badge-missing {{
      background: rgba(255, 59, 92, 0.15);
      color: var(--accent-red);
      border: 1px solid rgba(255, 59, 92, 0.4);
    }}
    .code-block {{
      background: #0d131f;
      border: 1px solid var(--border-color);
      border-radius: 6px;
      padding: 1rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.82rem;
      color: #93c5fd;
      overflow-x: auto;
      white-space: pre-wrap;
    }}
    .ai-box {{
      background: linear-gradient(145deg, rgba(0, 210, 255, 0.05), rgba(15, 23, 42, 0.6));
      border: 1px solid rgba(0, 210, 255, 0.3);
      border-radius: 8px;
      padding: 1.25rem;
      margin-top: 1rem;
    }}
    .ai-box h4 {{
      color: var(--accent-cyan);
      font-size: 0.95rem;
      margin-bottom: 0.5rem;
    }}
    .ai-box p {{
      font-size: 0.88rem;
      color: var(--text-main);
      margin-bottom: 0.75rem;
    }}
    .recom-list {{
      list-style-type: none;
      padding-left: 0;
    }}
    .recom-list li {{
      position: relative;
      padding-left: 1.5rem;
      margin-bottom: 0.5rem;
      font-size: 0.88rem;
    }}
    .recom-list li::before {{
      content: "➔";
      position: absolute;
      left: 0;
      color: var(--accent-cyan);
    }}
    /* Attack Pathway & Port Threat Profiles */
    .report-attack-stage {{
      background: var(--bg-card-alt);
      border: 1px solid var(--border-color);
      border-left: 4px solid var(--accent-cyan);
      border-radius: 6px;
      padding: 0.9rem 1rem;
      margin-bottom: 0.75rem;
    }}
    .report-attack-stage.stage-crit {{
      border-left-color: var(--accent-red);
      background: rgba(255, 59, 92, 0.05);
    }}
    .stage-header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 0.4rem;
      font-weight: 600;
    }}
    .mitre-badge {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.72rem;
      color: #a78bfa;
      background: rgba(167, 139, 250, 0.12);
      border: 1px solid rgba(167, 139, 250, 0.3);
      padding: 2px 6px;
      border-radius: 4px;
    }}
    .stage-desc {{
      font-size: 0.85rem;
      color: var(--text-muted);
      margin-bottom: 0.5rem;
      line-height: 1.5;
    }}
    .stage-defense {{
      font-size: 0.8rem;
      color: #a7f3d0;
      background: rgba(0, 255, 157, 0.05);
      border: 1px solid rgba(0, 255, 157, 0.2);
      padding: 6px 10px;
      border-radius: 4px;
    }}
    .report-port-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
      gap: 1rem;
      margin-top: 0.75rem;
    }}
    .report-port-card {{
      background: var(--bg-card-alt);
      border: 1px solid var(--border-color);
      border-radius: 6px;
      padding: 0.9rem;
    }}
    .report-port-card.card-crit {{
      border-top: 3px solid var(--accent-red);
    }}
    .report-port-card.card-high {{
      border-top: 3px solid var(--accent-amber);
    }}
    .report-port-card.card-med {{
      border-top: 3px solid var(--accent-cyan);
    }}
    .report-port-card.card-low {{
      border-top: 3px solid var(--accent-green);
    }}
    .hacker-box-report {{
      background: rgba(255, 59, 92, 0.06);
      border: 1px solid rgba(255, 59, 92, 0.2);
      border-radius: 4px;
      padding: 7px 10px;
      margin: 8px 0;
      font-size: 0.8rem;
      line-height: 1.45;
      color: #fecdd3;
    }}
    .hardening-box-report {{
      background: rgba(0, 210, 255, 0.06);
      border: 1px solid rgba(0, 210, 255, 0.2);
      border-radius: 4px;
      padding: 7px 10px;
      font-size: 0.8rem;
      line-height: 1.45;
      color: #bae6fd;
    }}
    .cve-badge {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.68rem;
      background: rgba(255, 59, 92, 0.12);
      color: #ff809b;
      padding: 1px 5px;
      border-radius: 3px;
      display: inline-block;
      margin: 2px 2px 2px 0;
    }}
    .report-footer {{
      margin-top: 3rem;
      padding-top: 1.5rem;
      border-top: 1px solid var(--border-color);
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 0.78rem;
      color: var(--text-muted);
    }}
    .no-print-bar {{
      max-width: 960px;
      margin: 0 auto 1.5rem auto;
      display: flex;
      justify-content: space-between;
      align-items: center;
      background: var(--bg-card);
      border: 1px solid var(--border-color);
      padding: 0.75rem 1.25rem;
      border-radius: 8px;
    }}
    .btn-action {{
      background: var(--accent-cyan);
      color: #050b14;
      border: none;
      padding: 0.5rem 1rem;
      border-radius: 6px;
      font-weight: 700;
      cursor: pointer;
      font-size: 0.85rem;
      transition: all 0.2s;
    }}
    .btn-action:hover {{
      opacity: 0.9;
      transform: translateY(-1px);
    }}
    .btn-secondary {{
      background: #1e293b;
      color: #fff;
      border: 1px solid var(--border-color);
      padding: 0.5rem 1rem;
      border-radius: 6px;
      font-weight: 600;
      cursor: pointer;
      font-size: 0.85rem;
    }}
    @media print {{
      body {{
        background-color: #fff !important;
        color: #0f172a !important;
        padding: 0 !important;
      }}
      .no-print-bar {{
        display: none !important;
      }}
      .report-container {{
        border: none !important;
        box-shadow: none !important;
        background: #fff !important;
        color: #0f172a !important;
        padding: 0 !important;
        max-width: 100% !important;
      }}
      .report-header, .section-title, .report-footer {{
        border-color: #cbd5e1 !important;
      }}
      .report-title-area h1, .section-title {{
        color: #0f172a !important;
      }}
      .report-meta-grid {{
        background: #f8fafc !important;
        border-color: #e2e8f0 !important;
      }}
      .meta-value {{
        color: #0f172a !important;
      }}
      .tech-table th {{
        background: #f1f5f9 !important;
        color: #0f172a !important;
        border-color: #cbd5e1 !important;
      }}
      .tech-table td {{
        color: #1e293b !important;
        border-color: #e2e8f0 !important;
      }}
      .code-block {{
        background: #f8fafc !important;
        color: #0f172a !important;
        border-color: #cbd5e1 !important;
      }}
      .ai-box {{
        background: #f8fafc !important;
        border-color: #94a3b8 !important;
      }}
      .ai-box h4 {{
        color: #0369a1 !important;
      }}
      .ai-box p, .recom-list li {{
        color: #1e293b !important;
      }}
      .report-attack-stage, .report-port-card {{
        background: #f8fafc !important;
        border-color: #cbd5e1 !important;
      }}
      .stage-desc {{
        color: #334155 !important;
      }}
      .stage-defense, .hardening-box-report {{
        background: #f0fdf4 !important;
        color: #166534 !important;
        border-color: #86efac !important;
      }}
      .hacker-box-report {{
        background: #fff1f2 !important;
        color: #9f1239 !important;
        border-color: #fecdd3 !important;
      }}
    }}
  </style>
</head>
<body>

  <div class="no-print-bar">
    <div style="display:flex;align-items:center;gap:8px;">
      <span style="font-size:1.1rem;">🛡️</span>
      <strong>Cybersecurity Toolkit Audit Report</strong>
      <span style="font-size:0.75rem;color:var(--text-muted);margin-left:8px;">ID: #{html.escape(str(record_id))}</span>
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      <a href="/api/reports/{record_id}?format=markdown&download=true" class="btn-secondary" style="text-decoration:none;display:inline-flex;align-items:center;gap:4px;">📝 Markdown (.md)</a>
      <a href="/api/reports/{record_id}?format=json&download=true" class="btn-secondary" style="text-decoration:none;display:inline-flex;align-items:center;gap:4px;">💾 JSON</a>
      <button class="btn-action" onclick="window.print()">🖨️ Print / Save as PDF</button>
    </div>
  </div>

  <div class="report-container">
    <div class="report-header">
      <div class="report-title-area">
        <h1>{tool_icon} {html.escape(tool_display)}</h1>
        <p>SOC Telemetry &amp; Vulnerability Assessment Report</p>
      </div>
      <div>
        {get_risk_badge_html(risk_level)}
      </div>
    </div>

    <!-- Metadata Grid -->
    <div class="report-meta-grid">
      <div class="meta-item">
        <span class="meta-label">Target / Artifact</span>
        <span class="meta-value">{html.escape(str(target))}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Audit Timestamp</span>
        <span class="meta-value">{html.escape(formatted_date)}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Report ID</span>
        <span class="meta-value">SEC-AUDIT-#{html.escape(str(record_id))}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Operational Status</span>
        <span class="meta-value" style="color:var(--accent-green);">{html.escape(status)}</span>
      </div>
    </div>

    <!-- Executive Summary Card -->
    <div class="section-card">
      <div class="section-title">📌 Executive Summary</div>
      <p style="font-size:0.95rem;margin-bottom:0.75rem;">{html.escape(summary)}</p>
    </div>

    <!-- Technical Telemetry & Findings -->
    <div class="section-card">
      <div class="section-title">🔬 Technical Telemetry &amp; Findings</div>
      {tech_details_html}
    </div>

    <!-- Threat Intelligence & SOC Advisory -->
    {ai_html}

    <!-- Footer -->
    <div class="report-footer">
      <div>Generated by <strong>Cybersecurity Toolkit v1.0.0</strong> // SOC Platform</div>
      <div>Confidential Security Audit Document &bull; For Authorized Defensive Use Only</div>
    </div>
  </div>

</body>
</html>
"""
    return html_content

# =============================================================================
# MARKDOWN REPORT GENERATOR
# =============================================================================

def generate_markdown_report(record: Dict[str, Any]) -> str:
    """Generates a clean GitHub/GitLab-flavored Markdown report."""
    tool_type = record.get("tool_type", "UNKNOWN_TOOL")
    target = record.get("target", "N/A")
    summary = record.get("summary", "No summary available.")
    status = record.get("status", "COMPLETED")
    risk_level = record.get("risk_level", "INFO").upper()
    created_at = record.get("created_at", datetime.now(timezone.utc).isoformat())
    record_id = record.get("id", "LIVE-SCAN")
    details = record.get("details", {})
    ai_analysis = details.get("ai_analysis") or {}

    tool_display = TOOL_DISPLAY_NAMES.get(tool_type, tool_type.replace("_", " ").title())
    tool_icon = TOOL_ICONS.get(tool_type, "🛡️")

    md_lines = [
        f"# {tool_icon} Security Audit Report: {tool_display}",
        "",
        f"> **Confidential Security Audit Document** | Generated by Cybersecurity Toolkit v1.0.0",
        "",
        "## 📋 Audit Overview",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| **Report ID** | `SEC-AUDIT-#{record_id}` |",
        f"| **Tool Module** | {tool_display} |",
        f"| **Target / Artifact** | `{target}` |",
        f"| **Risk Assessment** | **{risk_level}** |",
        f"| **Execution Status** | `{status}` |",
        f"| **Audit Timestamp** | `{created_at}` |",
        "",
        "---",
        "",
        "## 📌 Executive Summary",
        "",
        f"{summary}",
        ""
    ]

    # Technical Findings Section
    md_lines.append("## 🔬 Technical Telemetry & Findings")
    md_lines.append("")
    md_lines.extend(_render_tool_technical_markdown(tool_type, details))
    md_lines.append("")

    # AI Threat Assessment & Remediation
    if ai_analysis:
        md_lines.append("---")
        md_lines.append("")
        md_lines.append("## 🤖 Threat Intelligence & Actionable SOC Advisory")
        md_lines.append("")
        if ai_analysis.get("executive_summary"):
            md_lines.append(f"**Advisor Summary**: {ai_analysis['executive_summary']}")
            md_lines.append("")
        if ai_analysis.get("threat_assessment"):
            md_lines.append(f"**Threat Assessment**: {ai_analysis['threat_assessment']}")
            md_lines.append("")
        if ai_analysis.get("potential_impact"):
            md_lines.append(f"**Potential Impact**: {ai_analysis['potential_impact']}")
            md_lines.append("")
        
        recoms = ai_analysis.get("actionable_recommendations", [])
        if recoms:
            md_lines.append("### 🛡️ Prescribed Remediation Actions")
            md_lines.append("")
            for rec in recoms:
                md_lines.append(f"- [ ] {rec}")
            md_lines.append("")

        # Attack pathway simulation
        attack_pathway = ai_analysis.get("attack_pathway", [])
        if attack_pathway:
            md_lines.append("### ⚡ Adversary Attack Pathway Simulation (How Hackers Exploit This Target)")
            md_lines.append("")
            for st in attack_pathway:
                s_num = st.get("stage_number", 1)
                s_name = st.get("stage_name", "")
                m_id = st.get("mitre_id", "")
                tech = st.get("technique", "")
                actions = st.get("adversary_actions", "")
                ports = st.get("exploited_ports", [])
                defense = st.get("defense_countermeasure", "")
                
                md_lines.append(f"#### Stage {s_num}: {s_name} (`{m_id}: {tech}`)")
                md_lines.append(f"- **Adversary Mechanics**: {actions}")
                if ports:
                    md_lines.append(f"- **Targeted Port Vectors**: {', '.join(f'TCP {p}' for p in ports)}")
                md_lines.append(f"- **Defensive Countermeasure**: {defense}")
                md_lines.append("")

        # Port Threat Profiles
        port_profiles = ai_analysis.get("port_threat_profiles", [])
        if port_profiles:
            md_lines.append("### 🎯 Deep Port Threat Intelligence & Exploitation Profiles")
            md_lines.append("")
            for p in port_profiles:
                p_num = p.get("port")
                s_name = p.get("service_name")
                sev = p.get("severity", "MEDIUM")
                proto = p.get("protocol_class", "")
                cves = p.get("cve_classes", [])
                hacker = p.get("hacker_attack_vector", "")
                hard = p.get("hardening_guide", "")
                
                md_lines.append(f"#### Port {p_num} &bull; {s_name} [{sev}]")
                md_lines.append(f"- **Protocol Class**: `{proto}`")
                if cves:
                    md_lines.append(f"- **Vulnerability Classes / CVEs**: {', '.join(f'`{c}`' for c in cves)}")
                md_lines.append(f"- **How Hackers Exploit This Port**: {hacker}")
                md_lines.append(f"- **Hardening & Remediation**: {hard}")
                md_lines.append("")

        # MITRE ATT&CK Matrix Mapping
        mitre_map = ai_analysis.get("mitre_attack_mapping", [])
        if mitre_map:
            md_lines.append("### 🗺️ MITRE ATT&CK Matrix Mapping")
            md_lines.append("")
            for m in mitre_map:
                md_lines.append(f"- `{m}`")
            md_lines.append("")

    md_lines.append("---")
    md_lines.append("*End of Report &bull; Cybersecurity Operations Platform*")

    return "\n".join(md_lines)

# =============================================================================
# JSON REPORT GENERATOR
# =============================================================================

def generate_json_report(record: Dict[str, Any]) -> Dict[str, Any]:
    """Generates structured JSON technical export."""
    tool_type = record.get("tool_type", "UNKNOWN_TOOL")
    return {
        "report_metadata": {
            "report_id": f"SEC-AUDIT-{record.get('id', 'LIVE')}",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "generator": "Cybersecurity Toolkit v1.0.0",
            "tool_type": tool_type,
            "tool_name": TOOL_DISPLAY_NAMES.get(tool_type, tool_type),
            "target": record.get("target"),
            "risk_level": record.get("risk_level", "INFO"),
            "status": record.get("status", "COMPLETED"),
            "timestamp": record.get("created_at")
        },
        "summary": record.get("summary"),
        "telemetry": record.get("details", {}),
        "ai_threat_intelligence": (record.get("details", {}) or {}).get("ai_analysis", {})
    }

# =============================================================================
# BATCH AUDIT SUMMARY GENERATOR
# =============================================================================

def generate_batch_summary_html(records: List[Dict[str, Any]]) -> str:
    """Generates an executive multi-scan summary report across all historical records."""
    total_scans = len(records)
    risk_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    tool_counts = {}

    for r in records:
        rk = (r.get("risk_level") or "INFO").upper()
        risk_counts[rk] = risk_counts.get(rk, 0) + 1
        tt = r.get("tool_type", "OTHER")
        tool_counts[tt] = tool_counts.get(tt, 0) + 1

    rows_html = []
    for r in records:
        tool_type = r.get("tool_type", "UNKNOWN")
        tool_display = TOOL_DISPLAY_NAMES.get(tool_type, tool_type)
        tool_icon = TOOL_ICONS.get(tool_type, "🛡️")
        rk = r.get("risk_level", "INFO").upper()
        badge = get_risk_badge_html(rk)
        rows_html.append(f"""
        <tr>
          <td><strong>#{r.get('id', '-')}</strong></td>
          <td>{tool_icon} {html.escape(tool_display)}</td>
          <td><code>{html.escape(str(r.get('target', '-')))}</code></td>
          <td>{html.escape(r.get('summary', '-'))}</td>
          <td>{badge}</td>
          <td style="font-size:0.75rem;color:#94a3b8;">{html.escape(str(r.get('created_at', '-'))[:19])}</td>
        </tr>
        """)

    table_rows = "".join(rows_html)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Cybersecurity Toolkit - Consolidated SOC Audit Summary</title>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700;800&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet">
  <style>
    body {{ font-family: 'Inter', sans-serif; background: #0a0e17; color: #e2e8f0; padding: 2.5rem; }}
    .container {{ max-width: 1100px; margin: 0 auto; background: #111827; border: 1px solid #243049; border-radius: 12px; padding: 2.5rem; }}
    .header {{ display: flex; justify-content: space-between; border-bottom: 2px solid #243049; padding-bottom: 1.5rem; margin-bottom: 2rem; }}
    .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 1rem; margin-bottom: 2rem; }}
    .kpi-card {{ background: #1a2234; border: 1px solid #243049; padding: 1.25rem; border-radius: 8px; text-align: center; }}
    .kpi-num {{ font-size: 1.8rem; font-weight: 800; font-family: 'JetBrains Mono', monospace; }}
    .table {{ width: 100%; border-collapse: collapse; font-size: 0.85rem; margin-top: 1rem; }}
    .table th {{ background: #141c2e; padding: 10px; color: #00d2ff; text-align: left; border-bottom: 1px solid #243049; }}
    .table td {{ padding: 10px; border-bottom: 1px solid #1c273e; }}
    @media print {{ body {{ background: #fff; color: #000; padding: 0; }} .container {{ border: none; background: #fff; color: #000; }} }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1 style="font-size:1.6rem;color:#fff;">🛡️ Consolidated SOC Audit Log</h1>
        <p style="color:#94a3b8;font-size:0.85rem;margin-top:4px;">Executive Multi-Module Threat &amp; Reconnaissance Record</p>
      </div>
      <div>
        <button onclick="window.print()" style="background:#00d2ff;color:#000;padding:6px 14px;border:none;border-radius:6px;font-weight:700;cursor:pointer;">🖨️ Print / Save PDF</button>
      </div>
    </div>
    <div class="kpi-grid">
      <div class="kpi-card"><div style="color:#94a3b8;font-size:0.75rem;">TOTAL SCANS</div><div class="kpi-num" style="color:#fff;">{total_scans}</div></div>
      <div class="kpi-card"><div style="color:#ff3b5c;font-size:0.75rem;">CRITICAL FINDINGS</div><div class="kpi-num" style="color:#ff3b5c;">{risk_counts['CRITICAL']}</div></div>
      <div class="kpi-card"><div style="color:#ffb300;font-size:0.75rem;">HIGH / MED ALERTS</div><div class="kpi-num" style="color:#ffb300;">{risk_counts['HIGH'] + risk_counts['MEDIUM']}</div></div>
      <div class="kpi-card"><div style="color:#00ff9d;font-size:0.75rem;">VERIFIED / CLEAN</div><div class="kpi-num" style="color:#00ff9d;">{risk_counts['LOW'] + risk_counts['INFO']}</div></div>
    </div>
    <table class="table">
      <thead>
        <tr>
          <th>ID</th><th>Tool Module</th><th>Target</th><th>Findings Summary</th><th>Risk</th><th>Timestamp</th>
        </tr>
      </thead>
      <tbody>{table_rows}</tbody>
    </table>
  </div>
</body>
</html>"""

# =============================================================================
# HELPER RENDERING FUNCTIONS
# =============================================================================

def _render_ai_section_html(ai: Dict[str, Any]) -> str:
    if not ai:
        return ""
    
    exec_summary = ai.get("executive_summary", "")
    threat_ass = ai.get("threat_assessment", "")
    impact = ai.get("potential_impact", "")
    recoms = ai.get("actionable_recommendations", [])
    attack_pathway = ai.get("attack_pathway", [])
    port_profiles = ai.get("port_threat_profiles", [])
    mitre_mapping = ai.get("mitre_attack_mapping", [])

    recoms_html = "".join([f"<li>{html.escape(r)}</li>" for r in recoms])

    # Pathway HTML
    pathway_html = ""
    if attack_pathway:
        stages_html = []
        for st in attack_pathway:
            s_num = st.get("stage_number", 1)
            s_name = st.get("stage_name", "")
            m_id = st.get("mitre_id", "")
            tech = st.get("technique", "")
            actions = st.get("adversary_actions", "")
            ports = st.get("exploited_ports", [])
            defense = st.get("defense_countermeasure", "")
            is_crit = s_num == 3 and ai.get("risk_level") == "CRITICAL"

            port_tags = "".join([f'<span class="cve-badge" style="background:rgba(255,255,255,0.08);color:var(--text-main);">TCP {p}</span>' for p in ports])
            stages_html.append(f"""
            <div class="report-attack-stage {'stage-crit' if is_crit else ''}">
              <div class="stage-header">
                <div>
                  <span style="font-family:'JetBrains Mono', monospace; font-size:0.75rem; color:var(--accent-cyan);">STAGE {s_num}</span>
                  <strong style="margin-left:6px; color:#fff;">{html.escape(s_name)}</strong>
                </div>
                <span class="mitre-badge">{html.escape(m_id)}: {html.escape(tech)}</span>
              </div>
              <div class="stage-desc">{html.escape(actions)}</div>
              {f'<div style="margin-bottom:6px;font-size:0.78rem;">Vector Ports: {port_tags}</div>' if port_tags else ''}
              <div class="stage-defense"><strong>🛡️ Defense:</strong> {html.escape(defense)}</div>
            </div>
            """)
        pathway_html = f"""
        <div style="margin-top:1.5rem;">
          <h4>⚡ Adversary Attack Pathway Simulation (How Hackers Exploit This Target)</h4>
          {"".join(stages_html)}
        </div>
        """

    # Profiles HTML
    profiles_html = ""
    if port_profiles:
        cards_html = []
        for p in port_profiles:
            p_num = p.get("port")
            s_name = p.get("service_name")
            sev = (p.get("severity") or "MEDIUM").upper()
            proto = p.get("protocol_class", "")
            banner = p.get("banner", "")
            cves = p.get("cve_classes", [])
            hacker = p.get("hacker_attack_vector", "")
            hard = p.get("hardening_guide", "")
            sev_card = "card-crit" if sev == "CRITICAL" else ("card-high" if sev == "HIGH" else ("card-low" if sev == "LOW" else "card-med"))
            badge_class = "badge-critical" if sev == "CRITICAL" else ("badge-high" if sev == "HIGH" else ("badge-low" if sev == "LOW" else "badge-medium"))

            cve_pills = "".join([f'<span class="cve-badge">{html.escape(c)}</span>' for c in cves])
            cards_html.append(f"""
            <div class="report-port-card {sev_card}">
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
                <span style="font-family:'JetBrains Mono',monospace; font-weight:700; color:#fff;">Port {p_num}</span>
                <span class="metric-badge {badge_class}">{sev}</span>
              </div>
              <div style="font-size:0.82rem; color:var(--text-muted); margin-bottom:6px;">
                <strong>{html.escape(s_name)}</strong> &bull; {html.escape(proto)}
                {f'<br><code style="font-size:0.72rem;color:var(--accent-cyan);">{html.escape(banner)}</code>' if banner else ''}
              </div>
              {f'<div style="margin-bottom:6px;">{cve_pills}</div>' if cve_pills else ''}
              <div class="hacker-box-report">
                <strong>💀 How Hackers Exploit This Port:</strong><br>
                {html.escape(hacker)}
              </div>
              <div class="hardening-box-report">
                <strong>🛡️ Hardening &amp; Remediation:</strong><br>
                {html.escape(hard)}
              </div>
            </div>
            """)
        profiles_html = f"""
        <div style="margin-top:1.5rem;">
          <h4>🎯 Deep Port Threat Intelligence &amp; Exploitation Profiles</h4>
          <div class="report-port-grid">
            {"".join(cards_html)}
          </div>
        </div>
        """

    # MITRE ATT&CK Mapping
    mitre_html = ""
    if mitre_mapping:
        pills = "".join([f'<span class="mitre-badge" style="margin:2px 4px 2px 0;display:inline-block;">{html.escape(m)}</span>' for m in mitre_mapping])
        mitre_html = f"""
        <div style="margin-top:1.2rem;">
          <h4>🗺️ MITRE ATT&amp;CK Matrix Techniques Identified</h4>
          <div style="margin-top:6px;">{pills}</div>
        </div>
        """

    return f"""
    <div class="section-card">
      <div class="section-title">🤖 AI Threat Advisory &amp; Enterprise Attack Modeling</div>
      <div class="ai-box">
        <h4>Threat Assessment &amp; Context</h4>
        <p>{html.escape(threat_ass or exec_summary)}</p>
        
        {f'<h4>Potential Security Impact</h4><p>{html.escape(impact)}</p>' if impact else ''}
        
        {f'<h4>Prescribed Mitigation Actions</h4><ul class="recom-list">{recoms_html}</ul>' if recoms else ''}

        {pathway_html}
        {profiles_html}
        {mitre_html}
      </div>
    </div>
    """

def _render_tool_technical_html(tool_type: str, details: Dict[str, Any]) -> str:
    norm = normalize_tool_name(tool_type)

    if norm == "PORT_SCANNER":
        results = details.get("results", [])
        total = details.get("total_scanned", len(results))
        open_c = details.get("open_count", sum(1 for r in results if r.get("status") == "OPEN"))
        duration = details.get("duration_seconds", "-")
        
        rows = []
        for r in results:
            st = r.get("status", "CLOSED")
            badge_class = "badge-open" if st == "OPEN" else ("badge-closed" if st == "CLOSED" else "badge-mismatch")
            rows.append(f"""
            <tr>
              <td><strong>{r.get('port')}</strong></td>
              <td>{html.escape(str(r.get('service', 'Unknown')))}</td>
              <td><span class="badge {badge_class}">{st}</span></td>
              <td>{r.get('latency_ms', 0)} ms</td>
              <td><span style="color:#94a3b8;font-size:0.75rem;">{html.escape(r.get('banner') or '-')}</span></td>
            </tr>
            """)
        
        table_html = "".join(rows) if rows else "<tr><td colspan='5'>No port records.</td></tr>"
        sec_status = details.get("security_status", "SECURE" if open_c == 0 else "CRITICAL")
        hack_chance = details.get("hack_chance", "MINIMAL" if open_c == 0 else "HIGH")
        access_verdict = details.get("access_verdict", "Security posture evaluated.")
        status_color = "#00ff9d" if sec_status == "SECURE" else ("#ff3b5c" if sec_status == "CRITICAL" else "#ffb300")
        verdict_badge = "badge-verified" if sec_status == "SECURE" else ("badge-mismatch" if sec_status == "CRITICAL" else "badge-closed")

        verdict_card = f"""
        <div style="background:#141c2e;border-left:4px solid {status_color};padding:1rem 1.25rem;border-radius:6px;margin-bottom:1.25rem;">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.4rem;flex-wrap:wrap;gap:8px;">
            <strong style="font-size:1rem;color:{status_color};">🛡️ Security Status: {html.escape(sec_status)} &bull; Hack Risk: {html.escape(hack_chance)}</strong>
            <span class="badge {verdict_badge}">{html.escape(sec_status)}</span>
          </div>
          <div style="font-size:0.85rem;color:#cbd5e1;line-height:1.5;">{html.escape(access_verdict)}</div>
        </div>
        """

        return f"""
        {verdict_card}
        <div style="margin-bottom:0.75rem;font-size:0.85rem;color:var(--text-muted);">
          Scanned <strong>{total}</strong> ports in <strong>{duration}s</strong> &bull; Found <strong style="color:var(--accent-green);">{open_c}</strong> open service(s).
        </div>
        <table class="tech-table">
          <thead>
            <tr><th>Port</th><th>Service</th><th>Status</th><th>Latency</th><th>Banner Signature</th></tr>
          </thead>
          <tbody>{table_html}</tbody>
        </table>
        """

    elif norm == "FILE_HASHER":
        hashes = details.get("hashes", {})
        integrity = details.get("integrity_status", "UNVERIFIED")
        size = details.get("file_size_formatted", "-")
        expected = details.get("expected_hash")
        
        badge_class = "badge-verified" if integrity == "VERIFIED" else ("badge-mismatch" if integrity == "TAMPERED / MISMATCH" else "badge-closed")
        
        hash_rows = []
        for algo, val in hashes.items():
            hash_rows.append(f"""
            <tr>
              <td style="font-weight:700;color:var(--accent-cyan);">{algo.upper()}</td>
              <td style="word-break:break-all;">{html.escape(val)}</td>
            </tr>
            """)
        table_html = "".join(hash_rows)

        return f"""
        <div style="margin-bottom:1rem;display:flex;gap:1.5rem;flex-wrap:wrap;font-size:0.85rem;">
          <div>File Size: <strong>{html.escape(str(size))}</strong></div>
          <div>Integrity Status: <span class="badge {badge_class}">{html.escape(integrity)}</span></div>
          {f"<div>Expected Hash: <code>{html.escape(expected)}</code></div>" if expected else ""}
        </div>
        <table class="tech-table">
          <thead><tr><th style="width:120px;">Algorithm</th><th>Cryptographic Digest</th></tr></thead>
          <tbody>{table_html}</tbody>
        </table>
        """

    elif norm in ("PASSWORD_AUDITOR", "PASSWORD_CHECKER"):
        strength = details.get("strength", "WEAK")
        entropy = details.get("entropy_bits", 0.0)
        shannon = details.get("shannon_entropy", 0.0)
        score = details.get("score", 0)
        crack = details.get("crack_time", {})
        checks = details.get("checks", [])

        check_rows = []
        for c in checks:
            passed = c.get("passed", False)
            icon = "✅" if passed else "❌"
            badge_class = "badge-verified" if passed else "badge-missing"
            check_rows.append(f"""
            <tr>
              <td>{icon} {html.escape(c.get('name', ''))}</td>
              <td><span class="badge {badge_class}">{'PASS' if passed else 'FAIL'}</span></td>
              <td style="color:#94a3b8;">{html.escape(c.get('detail', ''))}</td>
            </tr>
            """)
        table_html = "".join(check_rows)

        return f"""
        <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(180px,1fr));gap:1rem;margin-bottom:1.5rem;background:#141c2e;padding:1rem;border-radius:6px;">
          <div><span style="font-size:0.75rem;color:#94a3b8;">STRENGTH RATING</span><br><strong style="color:var(--accent-cyan);">{html.escape(strength)} ({score}/100)</strong></div>
          <div><span style="font-size:0.75rem;color:#94a3b8;">KEYSPACE ENTROPY</span><br><strong>{entropy} bits</strong></div>
          <div><span style="font-size:0.75rem;color:#94a3b8;">SHANNON ENTROPY</span><br><strong>{shannon} bits</strong></div>
          <div><span style="font-size:0.75rem;color:#94a3b8;">GPU CRACK RESISTANCE</span><br><strong style="color:var(--accent-green);">{html.escape(crack.get('offline_fast_hashcat', 'N/A'))}</strong></div>
        </div>
        <table class="tech-table">
          <thead><tr><th>Audit Policy Check</th><th>Status</th><th>Telemetry Detail</th></tr></thead>
          <tbody>{table_html}</tbody>
        </table>
        """

    elif norm in ("IP_INFO", "IPINFO"):
        geo = details.get("geo", {})
        threat = details.get("threat_intel", {})
        abuse_score = threat.get("abuse_score", 0)
        category = threat.get("threat_category", "CLEAN")
        verdict = threat.get("verdict", "No threat records.")
        score_color = "#ff3b5c" if abuse_score >= 60 else ("#ffb300" if abuse_score >= 25 else "#00ff9d")
        badge_class = "badge-mismatch" if abuse_score >= 60 else ("badge-closed" if abuse_score >= 25 else "badge-verified")

        return f"""
        <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(180px,1fr));gap:1rem;background:#141c2e;padding:1.25rem;border-radius:8px;margin-bottom:1rem;">
          <div><span style="font-size:0.75rem;color:#94a3b8;">PRIMARY IP</span><br><code>{html.escape(str(details.get('primary_ip', '-')))}</code></div>
          <div><span style="font-size:0.75rem;color:#94a3b8;">IP SCOPE</span><br><strong>{html.escape(str(details.get('ip_type', '-')))}</strong></div>
          <div><span style="font-size:0.75rem;color:#94a3b8;">REVERSE DNS (PTR)</span><br><code style="font-size:0.78rem;">{html.escape(str(details.get('hostname_ptr', '-')))}</code></div>
          <div><span style="font-size:0.75rem;color:#94a3b8;">COUNTRY / REGION</span><br><strong>{html.escape(str(geo.get('country', '-')))} ({html.escape(str(geo.get('country_code', 'N/A')))})</strong></div>
          <div><span style="font-size:0.75rem;color:#94a3b8;">ISP / CARRIER</span><br><strong>{html.escape(str(geo.get('isp', '-')))}</strong></div>
          <div><span style="font-size:0.75rem;color:#94a3b8;">ASN</span><br><code>{html.escape(str(geo.get('asn', '-')))}</code></div>
        </div>

        <div style="background:#141c2e;border-left:4px solid {score_color};padding:1rem;border-radius:6px;margin-bottom:1rem;">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.4rem;">
            <strong style="font-size:0.95rem;color:{score_color};">🛡️ Threat Intelligence &amp; Abuse Reputation: {abuse_score}%</strong>
            <span class="badge {badge_class}">{html.escape(category)}</span>
          </div>
          <div style="font-size:0.85rem;color:#cbd5e1;">{html.escape(verdict)}</div>
        </div>
        """

    elif norm in ("HEADER_CHECKER", "HEADERS"):
        findings = details.get("findings", [])
        leaks = details.get("information_disclosure", [])
        score = details.get("score", 0)
        grade = details.get("grade", "F")
        nginx = details.get("remediation_snippets", {}).get("nginx", "")

        rows = []
        for f in findings:
            st = f.get("status", "MISSING")
            badge_class = "badge-present" if st == "PRESENT" else ("badge-weak" if st == "WEAK" else "badge-missing")
            rows.append(f"""
            <tr>
              <td><strong>{html.escape(f.get('header', ''))}</strong></td>
              <td><span class="badge {badge_class}">{st}</span></td>
              <td style="color:#94a3b8;font-size:0.78rem;">{html.escape(f.get('value') or 'Header not declared')}</td>
            </tr>
            """)
        table_html = "".join(rows)

        leaks_html = ""
        if leaks:
            leaks_list = "".join([f"<li><strong>{html.escape(l.get('header', ''))}</strong>: {html.escape(l.get('value', ''))} ({html.escape(l.get('risk', ''))})</li>" for l in leaks])
            leaks_html = f"<div style='margin-top:1rem;'><h4 style='color:var(--accent-red);font-size:0.9rem;'>⚠️ Information Disclosure Leaks</h4><ul style='font-size:0.85rem;padding-left:1.25rem;color:#ff6b4a;'>{leaks_list}</ul></div>"

        return f"""
        <div style="display:flex;gap:1.5rem;align-items:center;background:#141c2e;padding:1rem;border-radius:6px;margin-bottom:1rem;">
          <div style="font-size:2rem;font-weight:800;color:var(--accent-cyan);font-family:'JetBrains Mono';">Grade {html.escape(grade)}</div>
          <div style="font-size:0.9rem;">Security Score: <strong>{score}/100</strong> &bull; Present: <strong style="color:var(--accent-green);">{details.get('present_count', 0)}</strong> &bull; Missing: <strong style="color:var(--accent-red);">{details.get('missing_count', 0)}</strong></div>
        </div>
        <table class="tech-table">
          <thead><tr><th>Security Header</th><th>Status</th><th>Server Declared Value</th></tr></thead>
          <tbody>{table_html}</tbody>
        </table>
        {leaks_html}
        {f'<div style="margin-top:1rem;"><h4 style="font-size:0.85rem;color:var(--accent-cyan);margin-bottom:0.5rem;">Recommended Nginx Hardening Directives</h4><div class="code-block">{html.escape(nginx)}</div></div>' if nginx else ''}
        """

    elif norm in ("LOG_ANALYZER", "LOGS"):
        events = details.get("events", [])
        attackers = details.get("top_attackers", [])
        breakdown = details.get("category_breakdown", {})

        breakdown_pills = " ".join([f"<span class='badge badge-weak' style='margin:2px;'>{html.escape(k)}: {v}</span>" for k, v in breakdown.items()])

        attacker_rows = []
        for a in attackers:
            rk = a.get("risk_level", "HIGH")
            badge_class = "badge-critical" if rk == "CRITICAL" else "badge-weak"
            attacker_rows.append(f"""
            <tr>
              <td><code>{html.escape(a.get('ip', ''))}</code></td>
              <td><span class="badge {badge_class}">{rk} ({a.get('threat_score', 0)}/100)</span></td>
              <td>{a.get('failed_logins', 0)}</td>
              <td style="font-size:0.75rem;color:#94a3b8;">{html.escape(', '.join(a.get('attack_types', [])))}</td>
            </tr>
            """)
        attacker_table = "".join(attacker_rows) if attacker_rows else "<tr><td colspan='4'>No attacker profiles identified.</td></tr>"

        return f"""
        <div style="margin-bottom:1rem;">
          <div style="font-size:0.85rem;color:var(--text-muted);margin-bottom:0.5rem;">Threat Breakdown:</div>
          <div>{breakdown_pills or 'No threats detected.'}</div>
        </div>
        <div style="font-size:0.95rem;font-weight:700;color:#fff;margin-top:1rem;margin-bottom:0.5rem;">Top Attacker Profiles</div>
        <table class="tech-table">
          <thead><tr><th>Source Attacker IP</th><th>Threat Score</th><th>Failed Logins</th><th>Signature Categories</th></tr></thead>
          <tbody>{attacker_table}</tbody>
        </table>
        """

    return f"<div class='code-block'>{html.escape(json.dumps(details, indent=2))}</div>"

def _render_tool_technical_markdown(tool_type: str, details: Dict[str, Any]) -> List[str]:
    norm = normalize_tool_name(tool_type)
    lines = []

    if norm == "PORT_SCANNER":
        results = details.get("results", [])
        sec_status = details.get("security_status", "SECURE" if details.get("open_count", 0) == 0 else "CRITICAL")
        hack_chance = details.get("hack_chance", "MINIMAL" if details.get("open_count", 0) == 0 else "HIGH")
        access_verdict = details.get("access_verdict", "Security posture evaluated.")
        lines.append("### 🛡️ Exploitability & Access Security Assessment")
        lines.append(f"- **Security Status**: **`{sec_status}`**")
        lines.append(f"- **Chances to Get Hacked**: **`{hack_chance}`**")
        lines.append(f"- **Access Risk Verdict**: {access_verdict}")
        lines.append("")
        lines.append(f"Scanned **{details.get('total_scanned', len(results))}** ports in **{details.get('duration_seconds', '-')}s** | Open ports: **{details.get('open_count', 0)}**")
        lines.append("")
        lines.append("| Port | Service | Status | Latency | Banner Signature |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for r in results:
            banner = (r.get("banner") or "-").replace("\n", " ").replace("|", "/")
            lines.append(f"| `{r.get('port')}` | {r.get('service')} | **{r.get('status')}** | {r.get('latency_ms')} ms | `{banner}` |")

    elif norm == "FILE_HASHER":
        hashes = details.get("hashes", {})
        lines.append(f"- **File Size**: `{details.get('file_size_formatted', '-')}`")
        lines.append(f"- **Integrity Status**: `{details.get('integrity_status', 'UNVERIFIED')}`")
        if details.get("expected_hash"):
            lines.append(f"- **Expected Hash**: `{details.get('expected_hash')}`")
        lines.append("")
        lines.append("| Algorithm | Checksum Digest |")
        lines.append("| :--- | :--- |")
        for algo, val in hashes.items():
            lines.append(f"| **{algo.upper()}** | `{val}` |")

    elif norm in ("PASSWORD_AUDITOR", "PASSWORD_CHECKER"):
        lines.append(f"- **Rating**: `{details.get('strength', 'N/A')}` ({details.get('score', 0)}/100)")
        lines.append(f"- **Keyspace Entropy**: `{details.get('entropy_bits', 0)} bits`")
        lines.append(f"- **Shannon Entropy**: `{details.get('shannon_entropy', 0)} bits`")
        crack = details.get("crack_time", {})
        lines.append(f"- **GPU Hashcat Cracking Resistance**: `{crack.get('offline_fast_hashcat', 'N/A')}`")
        lines.append("")
        lines.append("| Policy Check | Status | Details |")
        lines.append("| :--- | :--- | :--- |")
        for c in details.get("checks", []):
            st = "PASS" if c.get("passed") else "FAIL"
            lines.append(f"| {c.get('name')} | **{st}** | {c.get('detail')} |")

    elif norm in ("IP_INFO", "IPINFO"):
        geo = details.get("geo", {})
        threat = details.get("threat_intel", {})
        lines.append("| Property | Detail |")
        lines.append("| :--- | :--- |")
        lines.append(f"| **Primary IP** | `{details.get('primary_ip', '-')}` |")
        lines.append(f"| **Scope / Type** | `{details.get('ip_type', '-')}` |")
        lines.append(f"| **PTR (Reverse DNS)** | `{details.get('hostname_ptr', '-')}` |")
        lines.append(f"| **Country / Region** | `{geo.get('country', '-')} ({geo.get('country_code', 'N/A')})` |")
        lines.append(f"| **ISP / Carrier** | `{geo.get('isp', '-')}` |")
        lines.append(f"| **ASN** | `{geo.get('asn', '-')}` |")
        lines.append("")
        lines.append("### 🛡️ Threat Intelligence & Reputation")
        lines.append(f"- **Abuse Confidence Score**: `{threat.get('abuse_score', 0)}%`")
        lines.append(f"- **Threat Classification**: **{threat.get('threat_category', 'CLEAN')}** ({threat.get('threat_level', 'LOW')})")
        lines.append(f"- **Reputation Verdict**: {threat.get('verdict', 'Clean')}")
        if threat.get("indicators"):
            lines.append(f"- **Active Indicators**: {', '.join(threat.get('indicators', []))}")

    elif norm in ("HEADER_CHECKER", "HEADERS"):
        lines.append(f"**Security Grade**: `Grade {details.get('grade', 'F')}` ({details.get('score', 0)}/100)")
        lines.append("")
        lines.append("| Security Header | Status | Declared Value |")
        lines.append("| :--- | :--- | :--- |")
        for f in details.get("findings", []):
            lines.append(f"| `{f.get('header')}` | **{f.get('status')}** | `{f.get('value') or 'None'}` |")

    elif norm in ("LOG_ANALYZER", "LOGS"):
        lines.append(f"**Overall Threat Severity**: `{details.get('overall_severity', 'CLEAN')}`")
        lines.append("")
        lines.append("### Top Attacker Profiles")
        lines.append("| Attacker IP | Threat Score | Failed Logins | Signatures |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for a in details.get("top_attackers", []):
            lines.append(f"| `{a.get('ip')}` | `{a.get('threat_score')}/100` ({a.get('risk_level')}) | {a.get('failed_logins')} | `{', '.join(a.get('attack_types', []))}` |")

    else:
        lines.append("```json")
        lines.append(json.dumps(details, indent=2))
        lines.append("```")

    return lines
