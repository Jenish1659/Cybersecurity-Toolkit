// Cybersecurity Toolkit - Frontend Application Controller
const API_BASE = "";

let logThreatChart = null;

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
    alert("Please specify a target hostname or IP.");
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
  } catch (err) {
    alert(`Error: ${err.message}`);
  } finally {
    btn.disabled = false;
    spinner.classList.add("hidden");
  }
}

function renderPortResults(data) {
  document.getElementById("port-target-ip").innerText = `${data.target} (${data.resolved_ip})`;
  document.getElementById("port-stat-scanned").innerText = data.total_scanned;
  document.getElementById("port-stat-open").innerText = data.open_count;
  document.getElementById("port-stat-duration").innerText = `${data.duration_seconds}s`;
  
  const riskBadge = document.getElementById("port-stat-risk");
  riskBadge.innerText = data.risk_level;
  riskBadge.className = `metric-badge badge-${data.risk_level.toLowerCase()}`;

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
    alert("Please select a file to hash.");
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
  } catch (err) {
    alert(`Error: ${err.message}`);
  } finally {
    btn.disabled = false;
    spinner.classList.add("hidden");
  }
}

async function runTextHash() {
  const text = document.getElementById("hasher-text-input").value;
  const expectedHash = document.getElementById("hasher-expected").value.trim();

  if (!text) {
    alert("Please enter text to hash.");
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
  } catch (err) {
    alert(`Error: ${err.message}`);
  } finally {
    btn.disabled = false;
    spinner.classList.add("hidden");
  }
}

function renderHashResults(data) {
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
  passwordDebounceTimer = setTimeout(auditCurrentPassword, 250);
}

async function auditCurrentPassword() {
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
      body: JSON.stringify({ password: pwd })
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
  auditCurrentPassword();
}

// --------------------------------------------------------------------------
// 4. IP Intelligence
// --------------------------------------------------------------------------
async function runIpLookup() {
  const target = document.getElementById("ip-target").value.trim();
  if (!target) {
    alert("Please enter an IP address or domain.");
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
  } catch (err) {
    alert(`Error: ${err.message}`);
  } finally {
    btn.disabled = false;
    spinner.classList.add("hidden");
  }
}

function renderIpResults(data) {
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
    alert("Please enter a target URL.");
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
  } catch (err) {
    alert(`Error: ${err.message}`);
  } finally {
    btn.disabled = false;
    spinner.classList.add("hidden");
  }
}

function renderHeaderResults(data) {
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
    alert("Please provide log text or upload a log file.");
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
  } catch (err) {
    alert(`Error: ${err.message}`);
  } finally {
    btn.disabled = false;
    spinner.classList.add("hidden");
  }
}

function renderLogResults(data) {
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
            <span class="metric-badge badge-${rec.risk_level.toLowerCase()}">${rec.risk_level}</span>
            <strong style="color:#ffffff;">${escapeHtml(rec.target)}</strong>
          </div>
          <div style="font-size:0.85rem;color:var(--text-muted);">${escapeHtml(rec.summary)}</div>
          <div style="font-size:0.75rem;color:var(--text-muted);font-family:var(--font-mono);">${new Date(rec.created_at).toLocaleString()}</div>
        </div>
        <button class="btn-secondary" onclick="viewHistoryDetails(${rec.id})">Inspect</button>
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
    alert(`Tool: ${rec.tool_type}\nTarget: ${rec.target}\nSummary: ${rec.summary}\nRisk: ${rec.risk_level}\n\nDetails JSON:\n${JSON.stringify(rec.details, null, 2)}`);
  } catch (err) {
    alert("Could not load details: " + err.message);
  }
}

async function clearHistory() {
  if (!confirm("Are you sure you want to clear all scan history from SQLite?")) return;
  try {
    await fetch(`${API_BASE}/api/history`, { method: "DELETE" });
    loadScanHistory();
  } catch (err) {
    alert("Failed to clear history: " + err.message);
  }
}

function exportHistory() {
  window.open(`${API_BASE}/api/history/export/json`, "_blank");
}

// --------------------------------------------------------------------------
// AI Advisor Renderer Helper
// --------------------------------------------------------------------------
function renderAiAdvisor(containerId, ai) {
  const container = document.getElementById(containerId);
  if (!container || !ai) return;

  container.innerHTML = `
    <div class="ai-advisor-box">
      <div class="ai-advisor-header">
        <div class="ai-advisor-title">
          <span>🤖</span>
          <span>AI Threat Intelligence & Actionable Remediation</span>
        </div>
        <span class="metric-badge badge-${ai.risk_level.toLowerCase()}">Risk: ${ai.risk_level}</span>
      </div>
      <div class="ai-advisor-body">
        <div><strong>Executive Summary:</strong> ${escapeHtml(ai.executive_summary)}</div>
        <div><strong>Threat Assessment:</strong> ${escapeHtml(ai.threat_assessment)}</div>
        ${ai.potential_impact ? `<div><strong>Potential Impact:</strong> ${escapeHtml(ai.potential_impact)}</div>` : ''}
        <div style="margin-top:6px;">
          <strong>Remediation Directives:</strong>
          <div style="margin-top:4px;display:flex;flex-direction:column;gap:4px;">
            ${ai.actionable_recommendations.map(r => `<div class="ai-rec-item"><span class="ai-rec-bullet">›</span> <span>${escapeHtml(r)}</span></div>`).join("")}
          </div>
        </div>
      </div>
    </div>
  `;
}

// Helper Utilities
function copyToClipboard(text) {
  navigator.clipboard.writeText(text).then(() => {
    alert("Copied to clipboard!");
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
