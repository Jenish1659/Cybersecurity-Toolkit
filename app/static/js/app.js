// Cybersecurity Toolkit - Frontend Application Controller
const API_BASE = "";

let logThreatChart = null;
const activeScanData = {};

// Toast Notification System
function showToast(message, type = "info", duration = 3500) {
  const container = document.getElementById("cyber-toast-container");
  if (!container) return;

  const toast = document.createElement("div");
  toast.className = `cyber-toast toast-${type}`;

  const iconMap = {
    success: "🛡️",
    error: "🚨",
    warning: "⚠️",
    info: "ℹ️"
  };
  const icon = iconMap[type] || "ℹ️";

  toast.innerHTML = `
    <span class="cyber-toast-icon">${icon}</span>
    <span class="cyber-toast-content">${escapeHtml(message)}</span>
  `;

  toast.onclick = () => removeToast(toast);
  container.appendChild(toast);

  setTimeout(() => removeToast(toast), duration);
}

function removeToast(toast) {
  if (!toast || toast.dataset.removing) return;
  toast.dataset.removing = "true";
  toast.style.animation = "toastSlideOut 0.25s forwards";
  setTimeout(() => {
    if (toast.parentNode) toast.parentNode.removeChild(toast);
  }, 250);
}

document.addEventListener("DOMContentLoaded", () => {
  initTabs();
  initDragAndDrop();
  loadScanHistory();
});

// Tab Navigation
function initTabs() {
  const tabBtns = document.querySelectorAll(".tab-btn");
  tabBtns.forEach(btn => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-tab");
      
      tabBtns.forEach(b => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));
      
      btn.classList.add("active");
      const targetPanel = document.getElementById(targetId);
      if (targetPanel) {
        targetPanel.classList.add("active");
      }

      if (targetId === "history-panel") {
        loadScanHistory();
      }
    });
  });
}

// --------------------------------------------------------------------------
// 1. Port Scanner
// --------------------------------------------------------------------------
async function runPortScan() {
  const target = document.getElementById("port-target").value.trim();
  const ports = document.getElementById("port-range").value.trim() || "quick";
  const timeout = parseFloat(document.getElementById("port-timeout").value) || 0.8;
  
  if (!target) {
    showToast("Please specify a target hostname or IP.", "warning");
    return;
  }

  const btn = document.getElementById("btn-scan-ports");
  const spinner = document.getElementById("spinner-port");
  const resultsDiv = document.getElementById("port-results");

  btn.disabled = true;
  spinner.classList.remove("hidden");
  resultsDiv.classList.add("hidden");

  try {
    const res = await fetch(`${API_BASE}/api/ports/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, ports, timeout })
    });

    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Port scan failed.");

    renderPortResults(data);
    resultsDiv.classList.remove("hidden");
    showToast(`Scan completed: ${data.open_count} open ports detected.`, data.open_count > 0 ? "warning" : "success");
  } catch (err) {
    showToast(`Error: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    spinner.classList.add("hidden");
  }
}

function renderPortResults(data) {
  activeScanData["PORT_SCANNER"] = data;
  document.getElementById("btn-report-port")?.classList.remove("hidden");
  document.getElementById("btn-modal-port")?.classList.remove("hidden");

  document.getElementById("port-target-ip").innerText = `${data.target} (${data.resolved_ip})`;
  document.getElementById("port-stat-scanned").innerText = data.total_scanned;
  document.getElementById("port-stat-open").innerText = data.open_count;
  document.getElementById("port-stat-duration").innerText = `${data.duration_seconds}s`;
  
  const riskBadge = document.getElementById("port-stat-risk");
  riskBadge.innerText = data.risk_level;
  riskBadge.className = `metric-badge badge-${data.risk_level.toLowerCase()}`;

  // Populate Exploitability, Hack Probability & Security Verdict Box
  const verdictBadge = document.getElementById("port-security-verdict-badge");
  const hackChanceBadge = document.getElementById("port-hack-chance-badge");
  const verdictText = document.getElementById("port-access-verdict-text");
  const verdictIcon = document.getElementById("port-verdict-icon");
  const verdictBox = document.getElementById("port-verdict-box");

  const secStatus = data.security_status || (data.open_count === 0 ? "SECURE" : (data.risk_level === "CRITICAL" || data.risk_level === "HIGH" ? "CRITICAL" : "MODERATE"));
  const hackChance = data.hack_chance || (data.open_count === 0 ? "MINIMAL" : (secStatus === "CRITICAL" ? "HIGH" : "LOW"));
  const accessVerdict = data.access_verdict || (secStatus === "SECURE" 
    ? "SECURE: Target host is SECURE! All scanned ports are closed or stealth filtered. Zero open attack vectors found; unauthorized users cannot easily access this host."
    : (secStatus === "CRITICAL" 
      ? "CRITICAL RISK: High chances to get hacked! Sensitive ports are open. Anyone can easily access or attempt automated exploitation against these services."
      : "MODERATE EXPOSURE: Public services are exposed. Ensure regular software updates and strict firewall rules."));

  if (verdictBadge) {
    verdictBadge.innerText = secStatus;
    if (secStatus === "SECURE") {
      verdictBadge.className = "metric-badge badge-open";
      if (verdictIcon) verdictIcon.innerText = "🛡️";
      if (verdictBox) verdictBox.style.borderLeft = "4px solid var(--accent-green)";
    } else if (secStatus === "CRITICAL") {
      verdictBadge.className = "metric-badge badge-critical";
      if (verdictIcon) verdictIcon.innerText = "🚨";
      if (verdictBox) verdictBox.style.borderLeft = "4px solid var(--accent-red)";
    } else {
      verdictBadge.className = "metric-badge badge-medium";
      if (verdictIcon) verdictIcon.innerText = "⚠️";
      if (verdictBox) verdictBox.style.borderLeft = "4px solid var(--accent-yellow)";
    }
  }

  if (hackChanceBadge) {
    hackChanceBadge.innerText = `Hack Chance: ${hackChance}`;
    if (hackChance === "VERY HIGH" || hackChance === "HIGH") {
      hackChanceBadge.className = "metric-badge badge-critical";
    } else if (hackChance === "MODERATE") {
      hackChanceBadge.className = "metric-badge badge-medium";
    } else {
      hackChanceBadge.className = "metric-badge badge-open";
    }
  }

  if (verdictText) {
    verdictText.innerText = accessVerdict;
  }

  const tbody = document.getElementById("port-table-body");
  tbody.innerHTML = "";

  if (data.results.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:var(--text-muted);">No ports scanned.</td></tr>`;
  } else {
    data.results.forEach(r => {
      const tr = document.createElement("tr");
      let statusClass = "badge-closed";
      if (r.status === "OPEN") statusClass = "badge-open";
      else if (r.status === "FILTERED") statusClass = "badge-filtered";

      tr.innerHTML = `
        <td><strong>${r.port}</strong></td>
        <td>${escapeHtml(r.service)}</td>
        <td><span class="metric-badge ${statusClass}">${r.status}</span></td>
        <td>${r.latency_ms} ms</td>
        <td style="font-size:0.75rem;color:var(--text-muted);">${escapeHtml(r.banner || "-")}</td>
      `;
      tbody.appendChild(tr);
    });
  }

  // Render AI Threat Advisor
  renderAiAdvisor("port-ai-box", data.ai_analysis);
}

function loadPortSample(mode) {
  if (mode === "local") {
    document.getElementById("port-target").value = "127.0.0.1";
    document.getElementById("port-range").value = "21,22,80,443,3306,8000,8080";
  } else if (mode === "scanme") {
    document.getElementById("port-target").value = "scanme.nmap.org";
    document.getElementById("port-range").value = "22,80,9929";
  }
}

// --------------------------------------------------------------------------
// 2. File Hasher
// --------------------------------------------------------------------------
let selectedFile = null;

function initDragAndDrop() {
  const dropzone = document.getElementById("hasher-dropzone");
  const fileInput = document.getElementById("hasher-file-input");

  if (dropzone && fileInput) {
    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("dragover"); });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      if (e.dataTransfer.files.length) {
        selectedFile = e.dataTransfer.files[0];
        updateHasherFileLabel();
      }
    });

    fileInput.addEventListener("change", () => {
      if (fileInput.files.length) {
        selectedFile = fileInput.files[0];
        updateHasherFileLabel();
      }
    });
  }

  // Log Dropzone
  const logDropzone = document.getElementById("log-dropzone");
  const logFileInput = document.getElementById("log-file-input");
  if (logDropzone && logFileInput) {
    logDropzone.addEventListener("click", () => logFileInput.click());
    logDropzone.addEventListener("dragover", (e) => { e.preventDefault(); logDropzone.classList.add("dragover"); });
    logDropzone.addEventListener("dragleave", () => logDropzone.classList.remove("dragover"));
    logDropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      logDropzone.classList.remove("dragover");
      if (e.dataTransfer.files.length) {
        handleLogFileSelected(e.dataTransfer.files[0]);
      }
    });
    logFileInput.addEventListener("change", () => {
      if (logFileInput.files.length) {
        handleLogFileSelected(logFileInput.files[0]);
      }
    });
  }
}

function updateHasherFileLabel() {
  if (selectedFile) {
    document.getElementById("hasher-filename").innerText = `Selected: ${selectedFile.name} (${formatBytes(selectedFile.size)})`;
  }
}

async function runFileHash() {
  if (!selectedFile) {
    showToast("Please select a file to hash.", "warning");
    return;
  }

  const expectedHash = document.getElementById("hasher-expected").value.trim();
  const formData = new FormData();
  formData.append("file", selectedFile);
  if (expectedHash) formData.append("expected_hash", expectedHash);

  const btn = document.getElementById("btn-run-hasher");
  const spinner = document.getElementById("spinner-hasher");
  const resultsDiv = document.getElementById("hasher-results");

  btn.disabled = true;
  spinner.classList.remove("hidden");
  resultsDiv.classList.add("hidden");

  try {
    const res = await fetch(`${API_BASE}/api/hasher/file`, {
      method: "POST",
      body: formData
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Hashing failed.");

    renderHashResults(data);
    resultsDiv.classList.remove("hidden");
    showToast("Cryptographic hashes generated successfully.", "success");
  } catch (err) {
    showToast(`Error: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    spinner.classList.add("hidden");
  }
}

async function runTextHash() {
  const text = document.getElementById("hasher-text-input").value;
  const expectedHash = document.getElementById("hasher-expected").value.trim();

  if (!text) {
    showToast("Please enter text to hash.", "warning");
    return;
  }

  const btn = document.getElementById("btn-run-hasher");
  const spinner = document.getElementById("spinner-hasher");
  const resultsDiv = document.getElementById("hasher-results");

  btn.disabled = true;
  spinner.classList.remove("hidden");
  resultsDiv.classList.add("hidden");

  try {
    const res = await fetch(`${API_BASE}/api/hasher/text`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, expected_hash: expectedHash || null })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Text hashing failed.");

    renderHashResults(data);
    resultsDiv.classList.remove("hidden");
    showToast("Text hashes calculated successfully.", "success");
  } catch (err) {
    showToast(`Error: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    spinner.classList.add("hidden");
  }
}

function renderHashResults(data) {
  activeScanData["FILE_HASHER"] = data;
  document.getElementById("btn-report-hasher")?.classList.remove("hidden");
  document.getElementById("btn-modal-hasher")?.classList.remove("hidden");

  document.getElementById("hash-val-sha256").innerText = data.hashes.sha256;
  document.getElementById("hash-val-sha512").innerText = data.hashes.sha512;
  document.getElementById("hash-val-sha1").innerText = data.hashes.sha1;
  document.getElementById("hash-val-md5").innerText = data.hashes.md5;

  const matchCard = document.getElementById("hasher-match-status");
  if (data.expected_hash) {
    matchCard.classList.remove("hidden");
    if (data.match_status === "MATCH") {
      matchCard.innerHTML = `<span class="metric-badge badge-open">✅ INTEGRITY VERIFIED (Matches ${data.matched_algorithm})</span>`;
    } else {
      matchCard.innerHTML = `<span class="metric-badge badge-critical">❌ INTEGRITY TAMPERED / MISMATCH</span>`;
    }
  } else {
    matchCard.classList.add("hidden");
  }

  renderAiAdvisor("hasher-ai-box", data.ai_analysis);
}

// --------------------------------------------------------------------------
// 3. Password Strength Checker
// --------------------------------------------------------------------------
let passwordDebounceTimer = null;

function onPasswordInput() {
  clearTimeout(passwordDebounceTimer);
  passwordDebounceTimer = setTimeout(() => auditCurrentPassword(false), 250);
}

async function auditCurrentPassword(saveHistory = false) {
  const pwd = document.getElementById("pwd-input").value;
  const resultsDiv = document.getElementById("pwd-results");

  if (!pwd) {
    resultsDiv.classList.add("hidden");
    return;
  }

  try {
    const res = await fetch(`${API_BASE}/api/password/audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: pwd, save_history: saveHistory })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Audit failed.");

    renderPasswordResults(data);
    resultsDiv.classList.remove("hidden");
  } catch (err) {
    console.error(err);
  }
}

function renderPasswordResults(data) {
  activeScanData["PASSWORD_AUDITOR"] = data;
  document.getElementById("btn-report-password")?.classList.remove("hidden");
  document.getElementById("btn-modal-password")?.classList.remove("hidden");

  document.getElementById("pwd-score-val").innerText = `${data.score}/100`;
  const ratingBadge = document.getElementById("pwd-rating-badge");
  ratingBadge.innerText = data.strength;
  
  const meter = document.getElementById("pwd-meter-fill");
  meter.style.width = `${data.score}%`;

  if (data.strength === "VERY_STRONG" || data.strength === "STRONG") {
    ratingBadge.className = "metric-badge badge-open";
    meter.style.backgroundColor = "var(--accent-green)";
  } else if (data.strength === "FAIR") {
    ratingBadge.className = "metric-badge badge-medium";
    meter.style.backgroundColor = "var(--accent-yellow)";
  } else {
    ratingBadge.className = "metric-badge badge-critical";
    meter.style.backgroundColor = "var(--accent-red)";
  }

  document.getElementById("pwd-entropy-val").innerText = `${data.entropy_bits} bits`;
  document.getElementById("pwd-online-crack").innerText = data.crack_time.online_throttled;
  document.getElementById("pwd-gpu-crack").innerText = data.crack_time.offline_fast_hashcat;

  // Render Checks
  const checksList = document.getElementById("pwd-checklist");
  checksList.innerHTML = "";
  data.checks.forEach(c => {
    const item = document.createElement("div");
    item.className = "ai-rec-item";
    item.innerHTML = `
      <span>${c.passed ? "✅" : "❌"}</span>
      <span><strong>${escapeHtml(c.name)}</strong>: <span style="color:var(--text-muted);">${escapeHtml(c.detail)}</span></span>
    `;
    checksList.appendChild(item);
  });

  // Recommendations
  const recsDiv = document.getElementById("pwd-recs-list");
  recsDiv.innerHTML = "";
  data.recommendations.forEach(r => {
    const item = document.createElement("div");
    item.className = "ai-rec-item";
    item.innerHTML = `<span class="ai-rec-bullet">›</span> <span>${escapeHtml(r)}</span>`;
    recsDiv.appendChild(item);
  });

  renderAiAdvisor("pwd-ai-box", data.ai_analysis);
}

function loadPasswordSample(type) {
  const pwdInput = document.getElementById("pwd-input");
  if (type === "weak") pwdInput.value = "admin123";
  else if (type === "medium") pwdInput.value = "CyberSafe99";
  else if (type === "strong") pwdInput.value = "P@ssw0rd!_Enterprise992#";
  auditCurrentPassword(true);
}

// --------------------------------------------------------------------------
// 4. IP Intelligence
// --------------------------------------------------------------------------
async function runIpLookup() {
  const target = document.getElementById("ip-target").value.trim();
  if (!target) {
    showToast("Please enter an IP address or domain.", "warning");
    return;
  }

  const btn = document.getElementById("btn-ip-lookup");
  const spinner = document.getElementById("spinner-ip");
  const resultsDiv = document.getElementById("ip-results");

  btn.disabled = true;
  spinner.classList.remove("hidden");
  resultsDiv.classList.add("hidden");

  try {
    const res = await fetch(`${API_BASE}/api/ipinfo/lookup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "IP lookup failed.");

    renderIpResults(data);
    resultsDiv.classList.remove("hidden");
    const threatScore = (data.threat_intel || {}).abuse_score || 0;
    showToast(`IP Intelligence resolved: ${threatScore}% threat score.`, threatScore >= 50 ? "warning" : "success");
  } catch (err) {
    showToast(`Error: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    spinner.classList.add("hidden");
  }
}

function renderIpResults(data) {
  activeScanData["IP_INFO"] = data;
  document.getElementById("btn-report-ip")?.classList.remove("hidden");
  document.getElementById("btn-modal-ip")?.classList.remove("hidden");

  document.getElementById("ip-val-primary").innerText = data.primary_ip;
  document.getElementById("ip-val-version").innerText = data.version;
  document.getElementById("ip-val-type").innerText = data.ip_type;
  document.getElementById("ip-val-ptr").innerText = data.hostname_ptr;

  const geo = data.geo || {};
  document.getElementById("ip-val-country").innerText = `${geo.country} (${geo.country_code || "N/A"})`;
  document.getElementById("ip-val-region").innerText = `${geo.city || "N/A"}, ${geo.region || "N/A"}`;
  document.getElementById("ip-val-isp").innerText = geo.isp || "N/A";
  document.getElementById("ip-val-asn").innerText = geo.asn || "N/A";

  if (geo.latitude && geo.longitude) {
    document.getElementById("ip-val-coords").innerText = `${geo.latitude}, ${geo.longitude}`;
  } else {
    document.getElementById("ip-val-coords").innerText = "N/A";
  }

  // Threat Intelligence Rendering
  const threat = data.threat_intel || {};
  const score = threat.abuse_score || 0;
  const badge = document.getElementById("ip-threat-badge");
  const verdict = document.getElementById("ip-threat-verdict");
  const meter = document.getElementById("ip-threat-meter");
  const indicatorsDiv = document.getElementById("ip-threat-indicators");

  if (badge && verdict && meter) {
    badge.innerText = `${threat.threat_category || "CLEAN"} (${score}%)`;
    verdict.innerText = threat.verdict || "No threat records detected.";
    meter.style.width = `${score}%`;

    if (score >= 60) {
      badge.className = "metric-badge badge-critical";
      meter.style.backgroundColor = "var(--accent-red)";
    } else if (score >= 25) {
      badge.className = "metric-badge badge-medium";
      meter.style.backgroundColor = "var(--accent-yellow)";
    } else {
      badge.className = "metric-badge badge-open";
      meter.style.backgroundColor = "var(--accent-green)";
    }

    if (indicatorsDiv) {
      indicatorsDiv.innerHTML = "";
      (threat.indicators || []).forEach(ind => {
        const span = document.createElement("span");
        span.className = "metric-badge";
        span.style.background = "rgba(255,255,255,0.06)";
        span.innerText = ind;
        indicatorsDiv.appendChild(span);
      });
    }
  }
}

function loadIpSample(sample) {
  document.getElementById("ip-target").value = sample;
}

// --------------------------------------------------------------------------
// 5. HTTP Header Auditor
// --------------------------------------------------------------------------
async function runHeaderScan() {
  const url = document.getElementById("header-url").value.trim();
  if (!url) {
    showToast("Please enter a target URL.", "warning");
    return;
  }

  const btn = document.getElementById("btn-header-scan");
  const spinner = document.getElementById("spinner-header");
  const resultsDiv = document.getElementById("header-results");

  btn.disabled = true;
  spinner.classList.remove("hidden");
  resultsDiv.classList.add("hidden");

  try {
    const res = await fetch(`${API_BASE}/api/headers/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Header scan failed.");

    renderHeaderResults(data);
    resultsDiv.classList.remove("hidden");
    showToast(`Header audit complete: Grade ${data.grade} (${data.score}/100)`, data.score >= 70 ? "success" : "warning");
  } catch (err) {
    showToast(`Error: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    spinner.classList.add("hidden");
  }
}

function renderHeaderResults(data) {
  activeScanData["HEADER_CHECKER"] = data;
  document.getElementById("btn-report-header")?.classList.remove("hidden");
  document.getElementById("btn-modal-header")?.classList.remove("hidden");

  const gradeEl = document.getElementById("header-grade-val");
  gradeEl.innerText = data.grade;
  gradeEl.style.color = data.grade_color;

  document.getElementById("header-score-val").innerText = `Score: ${data.score}/100`;
  document.getElementById("header-stat-present").innerText = data.present_count;
  document.getElementById("header-stat-missing").innerText = data.missing_count;
  document.getElementById("header-effective-url").innerText = data.effective_url;

  const tbody = document.getElementById("header-table-body");
  tbody.innerHTML = "";

  data.findings.forEach(f => {
    const tr = document.createElement("tr");
    let statusBadge = "badge-critical";
    if (f.status === "PRESENT") statusBadge = "badge-open";
    else if (f.status === "WEAK") statusBadge = "badge-medium";

    tr.innerHTML = `
      <td><strong>${escapeHtml(f.header)}</strong><br><small style="color:var(--text-muted);">${escapeHtml(f.display_name)}</small></td>
      <td><span class="metric-badge ${statusBadge}">${f.status}</span></td>
      <td><span class="metric-badge badge-${f.importance.toLowerCase()}">${f.importance}</span></td>
      <td style="font-size:0.75rem;max-width:280px;word-break:break-all;">${f.value ? escapeHtml(f.value) : `<span style="color:var(--text-muted);">Not set</span>`}</td>
      <td style="font-size:0.75rem;color:var(--text-code);">${escapeHtml(f.recommended)}</td>
    `;
    tbody.appendChild(tr);
  });

  // Info disclosures
  const infoDiv = document.getElementById("header-leak-box");
  if (data.information_disclosure && data.information_disclosure.length > 0) {
    infoDiv.classList.remove("hidden");
    const leakList = document.getElementById("header-leaks-list");
    leakList.innerHTML = "";
    data.information_disclosure.forEach(lk => {
      const item = document.createElement("div");
      item.className = "ai-rec-item";
      item.innerHTML = `<span class="badge-critical">⚠️ ${escapeHtml(lk.header)}:</span> <span>${escapeHtml(lk.value)} (${escapeHtml(lk.risk)})</span>`;
      leakList.appendChild(item);
    });
  } else {
    infoDiv.classList.add("hidden");
  }

  // Remediation snippet
  document.getElementById("nginx-snippet-code").innerText = data.remediation_snippets.nginx || "# All critical headers present!";

  renderAiAdvisor("header-ai-box", data.ai_analysis);
}

function loadHeaderSample(url) {
  document.getElementById("header-url").value = url;
}

// --------------------------------------------------------------------------
// 6. Log Threat Analyzer
// --------------------------------------------------------------------------
let selectedLogFile = null;

function handleLogFileSelected(file) {
  selectedLogFile = file;
  document.getElementById("log-filename").innerText = `File: ${file.name} (${formatBytes(file.size)})`;
  // Read text preview into textarea
  const reader = new FileReader();
  reader.onload = (e) => {
    document.getElementById("log-text-input").value = e.target.result;
  };
  reader.readAsText(file);
}

async function runLogAnalysis() {
  const logText = document.getElementById("log-text-input").value.trim();
  const threshold = parseInt(document.getElementById("log-bf-threshold").value) || 3;

  if (!logText) {
    showToast("Please provide log text or upload a log file.", "warning");
    return;
  }

  const btn = document.getElementById("btn-run-logs");
  const spinner = document.getElementById("spinner-logs");
  const resultsDiv = document.getElementById("log-results");

  btn.disabled = true;
  spinner.classList.remove("hidden");
  resultsDiv.classList.add("hidden");

  try {
    const res = await fetch(`${API_BASE}/api/logs/text`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ log_text: logText, brute_force_threshold: threshold })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Log analysis failed.");

    renderLogResults(data);
    resultsDiv.classList.remove("hidden");
    showToast(`Log analysis complete: ${data.total_threat_events} threat events flagged.`, data.total_threat_events > 0 ? "warning" : "success");
  } catch (err) {
    showToast(`Error: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    spinner.classList.add("hidden");
  }
}

function renderLogResults(data) {
  activeScanData["LOG_ANALYZER"] = data;
  document.getElementById("btn-report-log")?.classList.remove("hidden");
  document.getElementById("btn-modal-log")?.classList.remove("hidden");

  document.getElementById("log-stat-lines").innerText = data.total_lines_analyzed;
  document.getElementById("log-stat-events").innerText = data.total_threat_events;
  
  const sevBadge = document.getElementById("log-stat-severity");
  sevBadge.innerText = data.overall_severity;
  sevBadge.className = `metric-badge badge-${data.overall_severity.toLowerCase()}`;

  // Attacker profiles table
  const tbody = document.getElementById("log-attackers-table-body");
  tbody.innerHTML = "";

  if (!data.top_attackers || data.top_attackers.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:var(--text-muted);">No threat actors detected in logs.</td></tr>`;
  } else {
    data.top_attackers.forEach(atk => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><strong>${escapeHtml(atk.ip)}</strong></td>
        <td><span class="metric-badge badge-${atk.risk_level.toLowerCase()}">${atk.risk_level} (${atk.threat_score})</span></td>
        <td>${escapeHtml(atk.attack_types.join(", "))}</td>
        <td>${atk.failed_logins}</td>
        <td>${atk.total_requests}</td>
      `;
      tbody.appendChild(tr);
    });
  }

  // Chronological threat event list
  const eventList = document.getElementById("log-events-list");
  eventList.innerHTML = "";
  data.events.forEach(evt => {
    const item = document.createElement("div");
    item.style.borderBottom = "1px solid rgba(255,255,255,0.06)";
    item.style.padding = "8px 0";
    item.innerHTML = `
      <div style="display:flex;justify-content:space-between;font-size:0.8rem;">
        <span class="metric-badge badge-${evt.severity.toLowerCase()}">${evt.severity}</span>
        <span style="color:var(--accent-cyan);font-family:var(--font-mono);">${escapeHtml(evt.source_ip)}</span>
        <span style="color:var(--text-muted);">${escapeHtml(evt.category)}</span>
      </div>
      <div class="code-box" style="margin-top:4px;padding:6px;font-size:0.75rem;">${escapeHtml(evt.raw_line)}</div>
    `;
    eventList.appendChild(item);
  });

  // Chart rendering
  renderThreatChart(data.category_breakdown);

  // Render AI Advisor
  renderAiAdvisor("log-ai-box", data.ai_analysis);
}

function renderThreatChart(breakdown) {
  const ctx = document.getElementById("logThreatChart");
  if (!ctx) return;

  const labels = Object.keys(breakdown);
  const counts = Object.values(breakdown);

  if (logThreatChart) {
    logThreatChart.destroy();
  }

  if (labels.length === 0) return;

  logThreatChart = new Chart(ctx, {
    type: "doughnut",
    data: {
      labels: labels,
      datasets: [{
        data: counts,
        backgroundColor: [
          "#ff3366",
          "#ff9100",
          "#9d4edd",
          "#00d2ff",
          "#ffb703",
          "#00ff9d"
        ],
        borderWidth: 0
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          position: "right",
          labels: { color: "#e2e8f0", font: { family: "Inter", size: 11 } }
        }
      }
    }
  });
}

async function loadLogSample(type) {
  let samplePath = "";
  if (type === "auth") samplePath = "/samples/auth_sample.log";
  else if (type === "nginx") samplePath = "/samples/nginx_access_sample.log";

  try {
    // If running standalone, embedded sample fallback
    if (type === "auth") {
      document.getElementById("log-text-input").value = `Aug 26 04:12:01 server sshd[12431]: Failed password for invalid user admin from 192.168.1.105 port 43210 ssh2
Aug 26 04:12:03 server sshd[12432]: Failed password for invalid user admin from 192.168.1.105 port 43212 ssh2
Aug 26 04:12:05 server sshd[12434]: Failed password for invalid user root from 192.168.1.105 port 43214 ssh2
Aug 26 04:12:08 server sshd[12436]: Failed password for invalid user test from 192.168.1.105 port 43216 ssh2
Aug 26 05:01:10 server sshd[12501]: Failed password for root from 45.33.32.156 port 39821 ssh2
Aug 26 05:01:12 server sshd[12503]: Failed password for root from 45.33.32.156 port 39825 ssh2
Aug 26 05:01:14 server sshd[12505]: Failed password for root from 45.33.32.156 port 39829 ssh2
Aug 26 05:30:00 server sudo: jenish : TTY=pts/0 ; PWD=/home/jenish ; USER=root ; COMMAND=/bin/systemctl restart nginx`;
    } else {
      document.getElementById("log-text-input").value = `192.168.1.10 - - [26/Aug/2026:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 4523 "-" "Mozilla/5.0"
198.51.100.45 - - [26/Aug/2026:10:05:12 +0000] "GET /login?user=admin'%20OR%20'1'='1 HTTP/1.1" 403 230 "-" "sqlmap/1.6.4"
198.51.100.45 - - [26/Aug/2026:10:05:14 +0000] "GET /api/v1/users?id=1%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 500 512 "-" "sqlmap/1.6.4"
203.0.113.88 - - [26/Aug/2026:10:12:00 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 404 180 "-" "Nikto/2.1.6"
203.0.113.88 - - [26/Aug/2026:10:12:02 +0000] "GET /.env HTTP/1.1" 404 180 "-" "Nikto/2.1.6"
192.0.2.14 - - [26/Aug/2026:10:20:30 +0000] "GET /search?q=<script>alert('XSS_AUDIT')</script> HTTP/1.1" 200 3400 "-" "Mozilla/5.0"`;
    }
  } catch (err) {
    console.error(err);
  }
}

// --------------------------------------------------------------------------
// 7. Scan History & Reports
// --------------------------------------------------------------------------
async function loadScanHistory() {
  const toolFilter = document.getElementById("history-filter") ? document.getElementById("history-filter").value : "ALL";
  const container = document.getElementById("history-list-container");
  if (!container) return;

  try {
    let url = `${API_BASE}/api/history?limit=50`;
    if (toolFilter && toolFilter !== "ALL") url += `&tool_type=${toolFilter}`;

    const res = await fetch(url);
    const data = await res.json();
    
    container.innerHTML = "";
    if (data.records.length === 0) {
      container.innerHTML = `<div style="text-align:center;color:var(--text-muted);padding:2rem;">No previous scans found in database.</div>`;
      return;
    }

    data.records.forEach(rec => {
      const item = document.createElement("div");
      item.className = "history-item";
      item.innerHTML = `
        <div style="display:flex;flex-direction:column;gap:4px;">
          <div style="display:flex;align-items:center;gap:8px;">
            <span class="metric-badge badge-low">${rec.tool_type}</span>
            <span class="metric-badge badge-${(rec.risk_level || 'info').toLowerCase()}">${rec.risk_level || 'INFO'}</span>
            <strong style="color:#ffffff;">${escapeHtml(rec.target)}</strong>
          </div>
          <div style="font-size:0.85rem;color:var(--text-muted);">${escapeHtml(rec.summary)}</div>
          <div style="font-size:0.75rem;color:var(--text-muted);font-family:var(--font-mono);">${new Date(rec.created_at).toLocaleString()}</div>
        </div>
        <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
          <a href="/api/reports/${rec.id}?format=html" target="_blank" class="btn-report btn-report-sm" style="text-decoration:none;"><span>📑</span> Full Report (PDF)</a>
          <a href="/api/reports/${rec.id}?format=markdown&download=true" class="btn-secondary" style="text-decoration:none;padding:4px 8px;font-size:0.75rem;">MD</a>
          <a href="/api/reports/${rec.id}?format=json&download=true" class="btn-secondary" style="text-decoration:none;padding:4px 8px;font-size:0.75rem;">JSON</a>
          <button class="btn-secondary" style="padding:4px 8px;font-size:0.75rem;" onclick="viewHistoryDetails(${rec.id})">🔍 Raw</button>
        </div>
      `;
      container.appendChild(item);
    });
  } catch (err) {
    console.error(err);
  }
}

async function viewHistoryDetails(recordId) {
  try {
    const res = await fetch(`${API_BASE}/api/history/${recordId}`);
    const rec = await res.json();
    openReportModal(recordId, rec.details, rec.tool_type);
    switchReportTab('json');
  } catch (err) {
    showToast("Could not load details: " + err.message, "error");
  }
}

async function clearHistory() {
  if (!confirm("Are you sure you want to clear all scan history from SQLite?")) return;
  try {
    await fetch(`${API_BASE}/api/history`, { method: "DELETE" });
    loadScanHistory();
    showToast("Scan history cleared successfully.", "info");
  } catch (err) {
    showToast("Failed to clear history: " + err.message, "error");
  }
}

function exportHistory() {
  showToast("Downloading JSON audit log...", "info");
  window.open(`${API_BASE}/api/history/export/json`, "_blank");
}

function exportHistoryCsv() {
  showToast("Downloading CSV audit log...", "info");
  window.location.href = `${API_BASE}/api/history/export/csv`;
}

function openBatchSummaryReport() {
  window.open(`${API_BASE}/api/reports/batch/summary`, "_blank");
}

// --------------------------------------------------------------------------
// 8. Report Generator & Modal Controller
// --------------------------------------------------------------------------
let currentReportState = {
  recordId: null,
  fallbackData: null,
  toolType: null,
  activeFormat: "html",
  htmlContent: "",
  markdownContent: "",
  jsonContent: ""
};

function exportActiveReport(toolType) {
  const data = activeScanData[toolType];
  if (!data) {
    showToast("No active scan data found. Please run a scan first.", "warning");
    return;
  }
  const recordId = data.record_id || null;
  openReportModal(recordId, data, toolType);
}

async function openLiveReportTab(toolType) {
  const data = activeScanData[toolType];
  if (!data) {
    showToast("Please run a scan first to generate a report.", "warning");
    return;
  }
  if (data.record_id) {
    window.open(`${API_BASE}/api/reports/${data.record_id}?format=html`, "_blank");
    return;
  }

  try {
    const reqPayload = {
      tool_type: toolType,
      target: data.target || data.filename || data.url || data.primary_ip || "Active Target",
      summary: data.summary || "Live Tool Telemetry Execution",
      status: data.status || "COMPLETED",
      risk_level: data.risk_level || data.overall_severity || "INFO",
      details: data,
      format: "html"
    };

    const res = await fetch(`${API_BASE}/api/reports/generate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(reqPayload)
    });
    const htmlText = await res.text();
    const blob = new Blob([htmlText], { type: "text/html" });
    const blobUrl = URL.createObjectURL(blob);
    window.open(blobUrl, "_blank");
  } catch (err) {
    openReportModal(null, data, toolType);
  }
}

function openReportForRecord(recordId) {
  window.open(`${API_BASE}/api/reports/${recordId}?format=html`, "_blank");
}

async function openReportModal(recordId, fallbackData, toolType) {
  currentReportState = {
    recordId: recordId,
    fallbackData: fallbackData,
    toolType: toolType || (fallbackData ? fallbackData.tool_type : "SECURITY_TOOL"),
    activeFormat: "html",
    htmlContent: "",
    markdownContent: "",
    jsonContent: ""
  };

  const modal = document.getElementById("report-modal-overlay");
  const titleEl = document.getElementById("modal-report-title");
  const metaEl = document.getElementById("modal-footer-meta");
  const iframe = document.getElementById("report-modal-iframe");
  const rawView = document.getElementById("report-modal-raw");

  titleEl.innerText = recordId ? `Security Audit Report (Record #${recordId})` : `Security Audit Report (Live Telemetry)`;
  metaEl.innerText = "Loading report telemetry...";

  modal.classList.add("active");
  switchReportTab("html");

  try {
    if (recordId) {
      // Fetch HTML, Markdown, and JSON in parallel
      const [resHtml, resMd, resJson] = await Promise.all([
        fetch(`${API_BASE}/api/reports/${recordId}?format=html`),
        fetch(`${API_BASE}/api/reports/${recordId}?format=markdown`),
        fetch(`${API_BASE}/api/reports/${recordId}?format=json`)
      ]);

      currentReportState.htmlContent = await resHtml.text();
      currentReportState.markdownContent = await resMd.text();
      currentReportState.jsonContent = JSON.stringify(await resJson.json(), null, 2);
    } else if (fallbackData) {
      // Fetch via POST /api/reports/generate
      const reqPayload = {
        tool_type: toolType,
        target: fallbackData.target || fallbackData.filename || fallbackData.url || fallbackData.primary_ip || "Active Target",
        summary: fallbackData.summary || "Live Tool Telemetry Execution",
        status: fallbackData.status || "COMPLETED",
        risk_level: fallbackData.risk_level || fallbackData.overall_severity || "INFO",
        details: fallbackData
      };

      const [resHtml, resMd, resJson] = await Promise.all([
        fetch(`${API_BASE}/api/reports/generate`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ...reqPayload, format: "html" })
        }),
        fetch(`${API_BASE}/api/reports/generate`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ...reqPayload, format: "markdown" })
        }),
        fetch(`${API_BASE}/api/reports/generate`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ...reqPayload, format: "json" })
        })
      ]);

      currentReportState.htmlContent = await resHtml.text();
      currentReportState.markdownContent = await resMd.text();
      currentReportState.jsonContent = JSON.stringify(await resJson.json(), null, 2);
    }

    // Populate iframe
    iframe.srcdoc = currentReportState.htmlContent;
    metaEl.innerText = "Audit report rendered & ready for export/printing.";
  } catch (err) {
    metaEl.innerText = `Error generating report: ${err.message}`;
  }
}

function closeReportModal() {
  document.getElementById("report-modal-overlay").classList.remove("active");
}

function closeReportModalOnBackdrop(event) {
  if (event.target && event.target.id === "report-modal-overlay") {
    closeReportModal();
  }
}

function switchReportTab(format) {
  currentReportState.activeFormat = format;

  document.querySelectorAll(".modal-tab-btn").forEach(btn => btn.classList.remove("active"));
  const activeBtn = document.getElementById(`mtab-${format}`);
  if (activeBtn) activeBtn.classList.add("active");

  const iframe = document.getElementById("report-modal-iframe");
  const rawView = document.getElementById("report-modal-raw");
  const printBtn = document.getElementById("btn-print-report");

  if (format === "html") {
    iframe.classList.remove("hidden");
    rawView.classList.add("hidden");
    iframe.srcdoc = currentReportState.htmlContent;
    if (printBtn) printBtn.classList.remove("hidden");
  } else if (format === "markdown") {
    iframe.classList.add("hidden");
    rawView.classList.remove("hidden");
    rawView.innerText = currentReportState.markdownContent || "Generating markdown...";
    if (printBtn) printBtn.classList.add("hidden");
  } else if (format === "json") {
    iframe.classList.add("hidden");
    rawView.classList.remove("hidden");
    rawView.innerText = currentReportState.jsonContent || "Generating JSON...";
    if (printBtn) printBtn.classList.add("hidden");
  }
}

function copyReportContent() {
  const fmt = currentReportState.activeFormat;
  let text = "";
  if (fmt === "html") text = currentReportState.htmlContent;
  else if (fmt === "markdown") text = currentReportState.markdownContent;
  else if (fmt === "json") text = currentReportState.jsonContent;

  if (!text) {
    alert("No report content available to copy.");
    return;
  }
  copyToClipboard(text);
}

function downloadCurrentReport() {
  const fmt = currentReportState.activeFormat;
  const recordId = currentReportState.recordId;

  if (recordId) {
    window.open(`${API_BASE}/api/reports/${recordId}?format=${fmt}&download=true`, "_blank");
  } else {
    // Generate file download directly in browser
    let content = "";
    let filename = `security_report_${(currentReportState.toolType || "tool").toLowerCase()}`;
    let mimeType = "text/plain";

    if (fmt === "html") {
      content = currentReportState.htmlContent;
      filename += ".html";
      mimeType = "text/html";
    } else if (fmt === "markdown") {
      content = currentReportState.markdownContent;
      filename += ".md";
      mimeType = "text/markdown";
    } else if (fmt === "json") {
      content = currentReportState.jsonContent;
      filename += ".json";
      mimeType = "application/json";
    }

    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }
}

function printModalReport() {
  const iframe = document.getElementById("report-modal-iframe");
  if (iframe && iframe.contentWindow) {
    try {
      iframe.contentWindow.focus();
      iframe.contentWindow.print();
    } catch (e) {
      // Fallback: open report in new tab to print
      if (currentReportState.recordId) {
        window.open(`${API_BASE}/api/reports/${currentReportState.recordId}?format=html`, "_blank");
      }
    }
  }
}

// --------------------------------------------------------------------------
// AI Advisor Renderer Helper
// --------------------------------------------------------------------------
function renderAiAdvisor(containerId, ai) {
  const container = document.getElementById(containerId);
  if (!container || !ai) return;

  const riskClass = (ai.risk_level || "low").toLowerCase();
  
  // Render Attack Pathway
  let pathwayHtml = "";
  if (ai.attack_pathway && ai.attack_pathway.length > 0) {
    pathwayHtml = `
      <hr class="ai-intel-divider">
      <div class="ai-intel-section-title">
        <span><span>⚡</span> Adversary Attack Pathway Simulation (How Hackers Exploit This Host)</span>
        <span class="mitre-pill">MITRE ATT&amp;CK Framework</span>
      </div>
      <div class="attack-pathway-timeline">
        ${ai.attack_pathway.map(stage => {
          let stageClass = "stage-card";
          if (stage.stage_number === 3 && ai.risk_level === "CRITICAL") {
            stageClass += " stage-critical";
          } else if (stage.stage_number === 3 && ai.risk_level === "HIGH") {
            stageClass += " stage-high";
          } else if (ai.risk_level === "LOW") {
            stageClass += " stage-secure";
          }

          const portsHtml = stage.exploited_ports && stage.exploited_ports.length > 0
            ? `<div class="stage-ports-row">
                 <span>Vector Ports:</span>
                 ${stage.exploited_ports.map(p => `<span class="stage-port-tag">TCP ${escapeHtml(p)}</span>`).join("")}
               </div>`
            : "";

          return `
            <div class="attack-stage-card ${stageClass}">
              <div class="stage-header-row">
                <div class="stage-title-wrap">
                  <span class="stage-badge">STAGE ${stage.stage_number}</span>
                  <span class="stage-name">${escapeHtml(stage.stage_name)}</span>
                </div>
                <span class="mitre-pill">${escapeHtml(stage.mitre_id)}: ${escapeHtml(stage.technique)}</span>
              </div>
              <div class="stage-action-text">${escapeHtml(stage.adversary_actions)}</div>
              ${portsHtml}
              <div class="stage-defense-box">
                <div><strong>Defense:</strong> ${escapeHtml(stage.defense_countermeasure)}</div>
              </div>
            </div>
          `;
        }).join("")}
      </div>
    `;
  }

  // Render Port Threat Profiles
  let profilesHtml = "";
  if (ai.port_threat_profiles && ai.port_threat_profiles.length > 0) {
    profilesHtml = `
      <hr class="ai-intel-divider">
      <div class="ai-intel-section-title">
        <span><span>🎯</span> Deep Port Threat Intelligence &amp; Exploitation Profiles</span>
        <span style="font-size:0.75rem;color:var(--text-muted);">${ai.port_threat_profiles.length} Active Target Service(s)</span>
      </div>
      <div class="port-profiles-grid">
        ${ai.port_threat_profiles.map(p => {
          const sevClass = (p.severity || "medium").toLowerCase();
          const cves = p.cve_classes || [];
          const mitres = p.mitre_techniques || [];

          return `
            <div class="port-profile-card card-${sevClass}">
              <div class="profile-card-header">
                <div class="profile-port-title">
                  <span class="profile-port-num">:${escapeHtml(p.port)}</span>
                  <span class="profile-service-name">${escapeHtml(p.service_name)}</span>
                </div>
                <span class="metric-badge badge-${sevClass}">${escapeHtml(p.severity)}</span>
              </div>
              <div style="font-size:0.78rem;color:var(--text-muted);">
                <span>Protocol: <strong style="color:var(--text-main);">${escapeHtml(p.protocol_class)}</strong></span>
                ${p.banner ? `<br><span>Banner: <code style="font-size:0.72rem;color:var(--accent-cyan);">${escapeHtml(p.banner)}</code></span>` : ''}
              </div>
              ${cves.length > 0 ? `
                <div>
                  <div style="font-size:0.72rem;font-weight:700;color:var(--text-muted);text-transform:uppercase;margin-bottom:3px;">CVE &amp; Attack Classes:</div>
                  <div class="cve-pills-row">
                    ${cves.map(c => `<span class="cve-pill">${escapeHtml(c)}</span>`).join("")}
                  </div>
                </div>
              ` : ''}
              <div class="hacker-vector-box">
                <div class="hacker-vector-title">
                  <span>💀</span> How Hackers Exploit This Port:
                </div>
                <div>${escapeHtml(p.hacker_attack_vector)}</div>
              </div>
              <div class="hardening-box">
                <div class="hardening-title">
                  <span>🛡️</span> Hardening &amp; Remediation:
                </div>
                <div>${escapeHtml(p.hardening_guide)}</div>
              </div>
              ${mitres.length > 0 ? `
                <div class="mitre-cloud">
                  ${mitres.map(m => `<span class="mitre-pill">${escapeHtml(m)}</span>`).join("")}
                </div>
              ` : ''}
            </div>
          `;
        }).join("")}
      </div>
    `;
  }

  // Render MITRE ATT&CK Matrix Cloud
  let mitreHtml = "";
  if (ai.mitre_attack_mapping && ai.mitre_attack_mapping.length > 0) {
    mitreHtml = `
      <hr class="ai-intel-divider">
      <div class="ai-intel-section-title">
        <span><span>🗺️</span> MITRE ATT&amp;CK Matrix Techniques Identified</span>
      </div>
      <div class="mitre-cloud">
        ${ai.mitre_attack_mapping.map(m => `<span class="mitre-pill">${escapeHtml(m)}</span>`).join("")}
      </div>
    `;
  }

  container.innerHTML = `
    <div class="ai-advisor-box">
      <div class="ai-advisor-header">
        <div class="ai-advisor-title">
          <span>🤖</span>
          <span>Enterprise AI Threat Intelligence &amp; Attack Advisor</span>
        </div>
        <span class="metric-badge badge-${riskClass}">Risk: ${escapeHtml(ai.risk_level)}</span>
      </div>
      <div class="ai-advisor-body">
        <div><strong>Executive Summary:</strong> ${escapeHtml(ai.executive_summary)}</div>
        <div style="margin-top:4px;"><strong>Threat Assessment:</strong> ${escapeHtml(ai.threat_assessment)}</div>
        ${ai.potential_impact ? `<div style="margin-top:4px;"><strong>Potential Impact:</strong> ${escapeHtml(ai.potential_impact)}</div>` : ''}
        
        <div style="margin-top:10px;">
          <strong>Strategic Remediation Directives:</strong>
          <div style="margin-top:6px;display:flex;flex-direction:column;gap:5px;">
            ${(ai.actionable_recommendations || []).map(r => `<div class="ai-rec-item"><span class="ai-rec-bullet">›</span> <span>${escapeHtml(r)}</span></div>`).join("")}
          </div>
        </div>

        ${pathwayHtml}
        ${profilesHtml}
        ${mitreHtml}
      </div>
    </div>
  `;
}

// Helper Utilities
function copyToClipboard(text) {
  navigator.clipboard.writeText(text).then(() => {
    showToast("Copied to clipboard!", "success");
  }).catch(() => {
    showToast("Unable to copy to clipboard.", "error");
  });
}

function copySnippet(elementId) {
  const text = document.getElementById(elementId).innerText;
  copyToClipboard(text);
}

function escapeHtml(str) {
  if (!str) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function formatBytes(bytes) {
  if (bytes === 0) return '0 Bytes';
  const k = 1024;
  const sizes = ['Bytes', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}
