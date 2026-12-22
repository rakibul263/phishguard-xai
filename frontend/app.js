/* PhishGuard XAI — Liquid Glass Controller (2-Tab Clean Console) */

(() => {
  "use strict";

  const STATE = {
    theme: "light",
    activeTab: "scanner",
    lastScan: null,
    selectedShapModel: "phiusiil",
    selectedDrawerModel: "phiusiil",
    drawerOpen: false,
    optionsOpen: false,
    thesisData: null,
    charts: {
      shap: null,
      thesisAccuracy: null,
      thesisAblation: null,
    },
  };

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function cssVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  function riskColor(prob) {
    if (prob >= 0.70) return "#F43F5E";
    if (prob >= 0.45) return "#F59E0B";
    return "#10B981";
  }

  function statusPillMeta(riskLevel) {
    if (riskLevel === "Safe" || riskLevel === "Legitimate") {
      return { cls: "status-safe", label: riskLevel === "Legitimate" ? "Legitimate" : "SAFE" };
    }
    if (riskLevel === "Suspicious") {
      return { cls: "status-suspicious", label: "SUSPICIOUS" };
    }
    if (riskLevel === "High Risk Phishing" || riskLevel === "Phishing") {
      return { cls: "status-phish", label: riskLevel === "Phishing" ? "Phishing" : "PHISHING" };
    }
    return { cls: "status-neutral", label: riskLevel || "Unknown" };
  }

  function fmtPct(prob) {
    if (prob === null || prob === undefined || Number.isNaN(prob)) return "—";
    return `${(prob * 100).toFixed(1)}%`;
  }

  // -------------------------------------------------------------------------
  // Theme Toggle (Dark / Light Liquid Glass)
  // -------------------------------------------------------------------------
  function applyTheme(theme) {
    STATE.theme = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", STATE.theme);
    try {
      localStorage.setItem("phishguard_theme_v2", STATE.theme);
    } catch {}
    const icon = $("theme-icon");
    if (icon) {
      icon.setAttribute("data-lucide", STATE.theme === "dark" ? "sun" : "moon");
      lucide.createIcons();
    }
    if (STATE.lastScan) renderShapPanel(STATE.selectedShapModel);
    if (STATE.thesisData && STATE.activeTab === "thesis") renderThesisCharts(STATE.thesisData);
  }

  // -------------------------------------------------------------------------
  // Tab Navigation (URL Scanner | Thesis Analytics)
  // -------------------------------------------------------------------------
  function switchTab(tab) {
    STATE.activeTab = tab;
    document.querySelectorAll(".nav-pill").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tab);
    });
    ["scanner", "thesis"].forEach((name) => {
      const el = $(`tab-${name}`);
      if (el) el.classList.toggle("hidden", name !== tab);
    });
    if (tab === "thesis") {
      if (!STATE.thesisData) {
        loadThesisMetrics();
      } else {
        renderThesisCharts(STATE.thesisData);
      }
    }
  }

  // -------------------------------------------------------------------------
  // Scan Options Popover & Switch
  // -------------------------------------------------------------------------
  function setOptionsOpen(open) {
    STATE.optionsOpen = open;
    $("options-popover").classList.toggle("hidden", !open);
    $("options-toggle-btn").setAttribute("aria-expanded", open ? "true" : "false");
  }

  function syncLiveSwitch() {
    const cb = $("live-fetch-checkbox");
    const sw = $("live-fetch-switch");
    sw.dataset.checked = cb.checked ? "true" : "false";
    sw.setAttribute("aria-checked", cb.checked ? "true" : "false");
  }

  // -------------------------------------------------------------------------
  // Live URL Scanner
  // -------------------------------------------------------------------------
  async function runSingleScan(url) {
    const errBox = $("scan-error");
    errBox.classList.add("hidden");
    setOptionsOpen(false);

    const btn = $("scan-btn");
    const btnText = $("scan-btn-text");
    btn.disabled = true;
    btnText.innerHTML = '<span class="spinner"></span><span>Scanning</span>';

    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: url.trim(),
          fusion_mode: $("fusion-mode").value,
          live_fetch: $("live-fetch-checkbox").checked,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `Scan failed (HTTP ${res.status})`);
      STATE.lastScan = data;
      renderScanResult(data);
    } catch (err) {
      errBox.textContent = err.message || "Could not analyze URL.";
      errBox.classList.remove("hidden");
    } finally {
      btn.disabled = false;
      btnText.textContent = "Scan URL";
    }
  }

  function renderScanResult(data) {
    $("scanner-empty").classList.add("hidden");
    $("scanner-results").classList.remove("hidden");

    const prob = data.fused_probability;
    const color = riskColor(prob);
    const pill = statusPillMeta(data.risk_level);

    // Layer 2: Primary Verdict Card
    const pillEl = $("verdict-pill");
    pillEl.className = `status-pill ${pill.cls}`;
    pillEl.textContent = pill.label;

    const titleMap = {
      Safe: "Legitimate Website",
      Suspicious: "Suspicious URL",
      "High Risk Phishing": "High Risk Phishing",
    };
    $("verdict-title").textContent = titleMap[data.risk_level] || data.risk_level;
    $("verdict-summary").textContent = data.verdict_summary || "";
    $("verdict-url").textContent = data.url;

    const arcLen = 232.48;
    const offset = arcLen * (1 - Math.max(0, Math.min(1, prob)));
    const arc = $("verdict-gauge-arc");
    arc.style.stroke = color;
    arc.style.strokeDashoffset = offset.toFixed(2);
    arc.style.filter = `drop-shadow(0 0 8px ${color}44)`;

    const scoreEl = $("verdict-score");
    scoreEl.textContent = fmtPct(prob);
    scoreEl.style.color = color;
    $("verdict-consensus").textContent = data.consensus_label;

    // Optional calm glass disagreement banner
    const banner = $("disagreement-banner");
    const note = data.disagreement_note;
    if (note) {
      $("disagreement-title").textContent = note.title;
      $("disagreement-message").textContent = note.message;
      banner.classList.remove("hidden");
    } else {
      banner.classList.add("hidden");
    }

    // Muted footer strip
    const modeLabelMap = {
      consensus: "Consensus-Aware",
      weighted: "Accuracy-Weighted",
      average: "Equal-Weight",
    };
    const diag = data.live_diagnostics || {};
    let netTag = "Offline Rules";
    if (diag.live_fetch_enabled) {
      if (diag.ssl_verified) netTag = "HTTPS Verified";
      else if (diag.dns_resolved === false) netTag = "Host Unreachable";
      else netTag = "No Valid TLS";
    } else if (data.url.startsWith("https://")) {
      netTag = "HTTPS Scheme";
    } else {
      netTag = "HTTP (Unencrypted)";
    }
    $("verdict-meta-strip").textContent = `Fusion: ${modeLabelMap[data.fusion_mode] || data.fusion_mode} · Scan Time: ${Math.round(data.latency_ms)} ms · ${netTag}`;

    renderModelCards(data);
    renderShapPanel(STATE.selectedShapModel);
    renderDrawerContent(data);
    lucide.createIcons();
  }

  function renderModelCards(data) {
    const grid = $("model-cards-grid");
    const order = ["mendeley", "uci", "phiusiil"];

    grid.innerHTML = order
      .map((key) => {
        const m = data.models[key];
        const prob = m.phishing_probability;
        const barColor = m.is_phishing ? "#F43F5E" : "#10B981";
        const pill = statusPillMeta(m.prediction);
        const weightPct = ((data.fusion_weights[key] || 0) * 100).toFixed(1);
        const isActive = STATE.selectedShapModel === key;

        return `
          <div class="model-card ${isActive ? "active-model" : ""}" data-select-model="${key}">
            <div class="flex items-center justify-between gap-2">
              <div class="flex items-center gap-1.5 min-w-0">
                <span class="text-sm font-semibold truncate">${esc(m.name)}</span>
                <button type="button" class="info-trigger no-print" aria-label="Model details" onclick="event.stopPropagation()">
                  <i data-lucide="info" class="w-3.5 h-3.5"></i>
                  <div class="info-tooltip font-mono-num">
                    <div><strong>${esc(m.algorithm)}</strong></div>
                    <div>Test Acc: ${(m.test_accuracy * 100).toFixed(2)}% · F1: ${(m.test_f1 * 100).toFixed(2)}%</div>
                    <div>Fusion Weight: ${weightPct}%</div>
                    <div>Latency: ${m.latency_ms.toFixed(0)} ms</div>
                  </div>
                </button>
              </div>
              <span class="status-pill ${pill.cls}">${esc(pill.label)}</span>
            </div>

            <div class="mt-5 space-y-2.5">
              <div class="text-2xl font-semibold font-mono-num" style="color: ${barColor};">${fmtPct(prob)}</div>
              <div class="progress-track">
                <div class="progress-fill" style="width: ${Math.max(2, prob * 100).toFixed(1)}%; background-color: ${barColor};"></div>
              </div>
            </div>

            <div class="mt-4 text-xs" style="color: var(--text-muted);">${esc(m.short_subtitle)}</div>
          </div>
        `;
      })
      .join("");

    grid.querySelectorAll(".model-card").forEach((card) => {
      card.addEventListener("click", () => {
        STATE.selectedShapModel = card.dataset.selectModel;
        renderModelCards(STATE.lastScan);
        renderShapPanel(STATE.selectedShapModel);
        lucide.createIcons();
      });
    });
  }

  function renderShapPanel(modelKey) {
    if (!STATE.lastScan) return;
    STATE.selectedShapModel = modelKey;

    document.querySelectorAll("#shap-model-tabs .segmented-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.shapModel === modelKey);
    });

    const m = STATE.lastScan.models[modelKey];
    const shap = m.shap;
    if (!shap) return;

    const reasons = shap.top_contributors.slice(0, 5);
    $("shap-reasons-list").innerHTML = reasons
      .map((item) => {
        const isPhish = item.shap_value >= 0;
        const dotColor = isPhish ? "#F43F5E" : "#10B981";
        return `
          <li class="flex items-start gap-2.5 text-[13px] leading-relaxed">
            <span class="w-1.5 h-1.5 rounded-full mt-2 shrink-0" style="background-color: ${dotColor};"></span>
            <span style="color: var(--text-secondary);">
              <strong class="font-medium" style="color: var(--text-primary);">${esc(item.display_name)}:</strong>
              ${esc(item.explanation)}
            </span>
          </li>
        `;
      })
      .join("");

    const items = shap.top_contributors.slice(0, 6);
    const labels = items.map((c) => c.display_name);
    const values = items.map((c) => c.shap_value);
    const colors = values.map((v) => (v >= 0 ? "rgba(244, 63, 94, 0.88)" : "rgba(16, 185, 129, 0.88)"));

    const ctx = $("shap-chart").getContext("2d");
    if (STATE.charts.shap) STATE.charts.shap.destroy();

    STATE.charts.shap = new Chart(ctx, {
      type: "bar",
      data: {
        labels,
        datasets: [
          {
            data: values,
            backgroundColor: colors,
            borderRadius: 6,
            barThickness: 18,
          },
        ],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 300 },
        layout: { padding: { left: 4, right: 12, top: 4, bottom: 4 } },
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: cssVar("--tooltip-bg"),
            titleColor: "#F8FAFC",
            bodyColor: "#CBD5E1",
            borderColor: "rgba(255,255,255,0.16)",
            borderWidth: 1,
            padding: 10,
            cornerRadius: 10,
            callbacks: {
              label(ctxItem) {
                const c = items[ctxItem.dataIndex];
                const sign = c.shap_value >= 0 ? "+" : "";
                return [
                  `SHAP impact: ${sign}${c.shap_value.toFixed(4)}`,
                  `Extracted value: ${c.value}`,
                  c.shap_value >= 0 ? "Pushes toward Phishing" : "Pulls toward Legitimate",
                ];
              },
            },
          },
        },
        scales: {
          x: {
            grid: { color: cssVar("--chart-grid") },
            ticks: {
              color: cssVar("--chart-tick"),
              font: { family: "JetBrains Mono", size: 11 },
            },
          },
          y: {
            grid: { display: false },
            ticks: {
              color: cssVar("--chart-label"),
              font: { family: "Inter", size: 12 },
              autoSkip: false,
            },
          },
        },
      },
    });
  }

  function renderDrawerContent(data) {
    const diag = data.live_diagnostics || {};
    const parts = [
      `DNS: ${diag.dns_resolved === null ? "Skipped" : diag.dns_resolved ? "Resolved" : "Failed"}`,
      `TLS: ${diag.ssl_verified ? `Verified${diag.ssl_issuer ? ` (${diag.ssl_issuer})` : ""}` : diag.live_fetch_enabled ? "Unverified" : "Skipped"}`,
      `HTTP: ${diag.http_status ?? "—"}`,
      `Redirects: ${diag.redirect_count ?? 0}`,
      `Live fetch: ${diag.live_fetch_ms ? `${Math.round(diag.live_fetch_ms)} ms` : "0 ms"}`,
    ];
    $("telemetry-strip").textContent = parts.join("  ·  ");
    renderDrawerTable(STATE.selectedDrawerModel, $("features-search").value);
  }

  function renderDrawerTable(modelKey, query = "") {
    if (!STATE.lastScan) return;
    STATE.selectedDrawerModel = modelKey;
    document.querySelectorAll("#drawer-model-tabs .segmented-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.drawerModel === modelKey);
    });
    const feats = STATE.lastScan.models[modelKey].extracted_features || [];
    const q = (query || "").trim().toLowerCase();
    const filtered = q
      ? feats.filter(
          (f) => f.display_name.toLowerCase().includes(q) || f.feature.toLowerCase().includes(q)
        )
      : feats;

    $("features-table-body").innerHTML = filtered
      .map(
        (f) => `
        <tr>
          <td>${esc(f.display_name)}</td>
          <td class="font-mono-num text-xs" style="color: var(--text-secondary);">${esc(f.feature)}</td>
          <td class="text-right font-mono-num text-xs font-medium">${esc(f.value)}</td>
        </tr>
      `
      )
      .join("");
  }

  function safeFilenameHost(rawUrl) {
    try {
      return new URL(rawUrl).hostname.replace(/[^a-zA-Z0-9.-]/g, "_");
    } catch {
      return "url";
    }
  }

  function triggerBlobDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.rel = "noopener";
    a.style.display = "none";
    document.body.appendChild(a);
    a.click();
    setTimeout(() => {
      a.remove();
      URL.revokeObjectURL(url);
    }, 5000);
  }

  function exportJson() {
    if (!STATE.lastScan) return;
    const host = safeFilenameHost(STATE.lastScan.url);
    const filename = `phishguard_${host}_${Date.now()}.json`;
    const blob = new Blob([JSON.stringify(STATE.lastScan, null, 2)], {
      type: "application/json;charset=utf-8",
    });
    triggerBlobDownload(blob, filename);

    const btn = $("export-json-btn");
    if (btn) {
      const orig = btn.innerHTML;
      btn.innerHTML = '<i data-lucide="check" class="w-3.5 h-3.5"></i><span>Exported</span>';
      lucide.createIcons();
      setTimeout(() => {
        btn.innerHTML = orig;
        lucide.createIcons();
      }, 1800);
    }
  }

  function buildPrintableReportHtml(data) {
    const probPct = fmtPct(data.fused_probability);
    const badgeColor = riskColor(data.fused_probability);
    const activeKey = STATE.selectedShapModel || "phiusiil";
    const activeModel = data.models[activeKey];
    const chartImg = STATE.charts.shap ? STATE.charts.shap.toBase64Image() : "";
    const diag = data.live_diagnostics || {};

    const modelRows = ["mendeley", "uci", "phiusiil"]
      .map((key) => {
        const m = data.models[key];
        const wPct = ((data.fusion_weights[key] || 0) * 100).toFixed(1);
        const col = m.is_phishing ? "#E11D48" : "#059669";
        return `
          <tr>
            <td><strong>${esc(m.name)}</strong><div class="sub">${esc(m.algorithm)}</div></td>
            <td><span class="pill" style="color:${col}; border-color:${col}44; background:${col}14;">${esc(m.prediction)}</span></td>
            <td class="num" style="color:${col}; font-weight:600;">${fmtPct(m.phishing_probability)}</td>
            <td class="num">${wPct}%</td>
            <td class="num">${(m.test_accuracy * 100).toFixed(2)}%</td>
            <td>${esc(m.short_subtitle)}</td>
          </tr>
        `;
      })
      .join("");

    const reasonsHtml = (activeModel.shap?.top_contributors || [])
      .slice(0, 5)
      .map((item) => {
        const col = item.shap_value >= 0 ? "#E11D48" : "#059669";
        const sign = item.shap_value >= 0 ? "+" : "";
        return `
          <li>
            <span class="dot" style="background:${col};"></span>
            <div>
              <strong>${esc(item.display_name)}</strong>
              <span class="mono" style="color:${col};">(${sign}${item.shap_value.toFixed(4)})</span> —
              ${esc(item.explanation)}
            </div>
          </li>
        `;
      })
      .join("");

    const noteHtml = data.disagreement_note
      ? `<div class="note"><strong>${esc(data.disagreement_note.title)}:</strong> ${esc(data.disagreement_note.message)}</div>`
      : "";

    const chartBlock = chartImg
      ? `<div class="chart-box"><img src="${chartImg}" alt="SHAP Feature Attribution Chart" /></div>`
      : "";

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>PhishGuard XAI Report — ${esc(safeFilenameHost(data.url))}</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif; color: #0F172A; margin: 0; padding: 32px; background: #FFFFFF; line-height: 1.5; }
    .wrap { max-width: 820px; margin: 0 auto; }
    .header { display: flex; justify-content: space-between; align-items: flex-end; border-bottom: 2px solid #E2E8F0; padding-bottom: 14px; margin-bottom: 22px; }
    .header h1 { font-size: 20px; margin: 0; }
    .meta { font-size: 12px; color: #64748B; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .verdict-card { border: 1px solid #CBD5E1; border-radius: 12px; padding: 20px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center; gap: 20px; }
    .verdict-score { text-align: right; min-width: 150px; }
    .score-num { font-size: 32px; font-weight: 700; font-family: ui-monospace, monospace; }
    .pill { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 600; border: 1px solid; }
    .url-box { margin-top: 10px; padding: 8px 12px; background: #F8FAFC; border: 1px solid #E2E8F0; border-radius: 8px; font-size: 12px; word-break: break-all; }
    .note { margin-bottom: 20px; padding: 12px 14px; background: #F1F5F9; border: 1px solid #CBD5E1; border-radius: 8px; font-size: 12.5px; color: #334155; }
    h2 { font-size: 14px; margin: 22px 0 10px 0; color: #1E293B; }
    table { width: 100%; border-collapse: collapse; font-size: 12.5px; margin-bottom: 18px; }
    th, td { padding: 9px 10px; border-bottom: 1px solid #E2E8F0; text-align: left; }
    th { background: #F8FAFC; color: #475569; font-weight: 600; }
    .num { text-align: right; font-family: ui-monospace, monospace; }
    .sub { font-size: 11px; color: #64748B; }
    .chart-box { border: 1px solid #E2E8F0; border-radius: 10px; padding: 12px; margin-bottom: 14px; text-align: center; background: ${STATE.theme === "dark" ? "#0F172A" : "#FFFFFF"}; }
    .chart-box img { max-width: 100%; height: auto; }
    ul { list-style: none; padding: 0; margin: 0; }
    li { display: flex; align-items: flex-start; gap: 10px; font-size: 12.5px; margin-bottom: 8px; color: #334155; }
    .dot { width: 8px; height: 8px; border-radius: 50%; margin-top: 6px; flex-shrink: 0; }
    .footer { margin-top: 26px; padding-top: 12px; border-top: 1px solid #E2E8F0; font-size: 11px; color: #64748B; display: flex; justify-content: space-between; }
    @media print { body { padding: 12px; } .chart-box { -webkit-print-color-adjust: exact; print-color-adjust: exact; } }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1>PhishGuard XAI — Phishing URL Inspection Report</h1>
        <div class="meta">Multi-Dataset Explainable Phishing Website Detector</div>
      </div>
      <div class="meta mono">${esc(new Date().toLocaleString())}</div>
    </div>

    <div class="verdict-card">
      <div style="flex:1; min-width:0;">
        <span class="pill" style="color:${badgeColor}; border-color:${badgeColor}55; background:${badgeColor}15;">${esc(data.risk_level.toUpperCase())}</span>
        <div style="font-size:18px; font-weight:600; margin-top:6px;">${esc(data.verdict)}</div>
        <div style="font-size:13px; color:#475569; margin-top:4px;">${esc(data.verdict_summary || "")}</div>
        <div class="url-box mono">${esc(data.url)}</div>
      </div>
      <div class="verdict-score">
        <div class="score-num" style="color:${badgeColor};">${probPct}</div>
        <div class="meta" style="margin-top:4px;">${esc(data.consensus_label)}</div>
        <div class="meta mono" style="margin-top:2px;">Fusion: ${esc(data.fusion_mode)} · ${Math.round(data.latency_ms)} ms</div>
      </div>
    </div>

    ${noteHtml}

    <h2>3-Model Ensemble Breakdown</h2>
    <table>
      <thead>
        <tr>
          <th>Model</th>
          <th>Prediction</th>
          <th class="num">Risk Score</th>
          <th class="num">Weight</th>
          <th class="num">Test Acc</th>
          <th>Feature Scope</th>
        </tr>
      </thead>
      <tbody>${modelRows}</tbody>
    </table>

    <h2>SHAP Explainability Insights (${esc(activeModel.name)})</h2>
    ${chartBlock}
    <ul>${reasonsHtml}</ul>

    <div class="footer mono">
      <span>DNS: ${diag.dns_resolved === null ? "Skipped" : diag.dns_resolved ? "Resolved" : "Failed"} · TLS: ${diag.ssl_verified ? "Verified" : "Unverified/Skipped"} · HTTP: ${diag.http_status ?? "—"}</span>
      <span>Generated by PhishGuard XAI</span>
    </div>
  </div>
</body>
</html>`;
  }

  function printReport() {
    if (!STATE.lastScan) return;
    const reportHtml = buildPrintableReportHtml(STATE.lastScan);

    // 1. Preferred: dedicated clean white-paper popup window (works even inside iframes)
    const popup = window.open("", "_blank", "width=920,height=780");
    if (popup) {
      popup.document.open();
      popup.document.write(reportHtml);
      popup.document.close();
      popup.focus();
      setTimeout(() => {
        try {
          popup.print();
        } catch {}
      }, 350);
      return;
    }

    // 2. Fallback if popup blocked: hidden print iframe
    try {
      const existing = document.getElementById("pg-print-frame");
      if (existing) existing.remove();
      const iframe = document.createElement("iframe");
      iframe.id = "pg-print-frame";
      iframe.style.position = "fixed";
      iframe.style.right = "0";
      iframe.style.bottom = "0";
      iframe.style.width = "0";
      iframe.style.height = "0";
      iframe.style.border = "0";
      document.body.appendChild(iframe);
      const doc = iframe.contentWindow.document;
      doc.open();
      doc.write(reportHtml);
      doc.close();
      setTimeout(() => {
        try {
          iframe.contentWindow.focus();
          iframe.contentWindow.print();
        } catch {
          // 3. Final fallback: download printable HTML report directly
          const blob = new Blob([reportHtml], { type: "text/html;charset=utf-8" });
          triggerBlobDownload(blob, `phishguard_report_${safeFilenameHost(STATE.lastScan.url)}.html`);
        }
      }, 350);
    } catch {
      const blob = new Blob([reportHtml], { type: "text/html;charset=utf-8" });
      triggerBlobDownload(blob, `phishguard_report_${safeFilenameHost(STATE.lastScan.url)}.html`);
    }
  }

  // -------------------------------------------------------------------------
  // Tab 2: Thesis Analytics & Leakage Audit
  // -------------------------------------------------------------------------
  async function loadThesisMetrics() {
    try {
      const res = await fetch("/api/thesis-metrics");
      if (!res.ok) throw new Error("Failed to load thesis metrics");
      const data = await res.json();
      STATE.thesisData = data;
      renderThesisDashboard(data);
    } catch (err) {
      console.error(err);
    }
  }

  function renderThesisDashboard(data) {
    $("thesis-dataset-cards").innerHTML = data.datasets
      .map(
        (d) => `
        <div class="glass-card p-6 space-y-4">
          <div class="flex items-start justify-between gap-2">
            <div>
              <h3 class="text-sm font-semibold">${esc(d.name)}</h3>
              <p class="text-xs mt-0.5" style="color: var(--text-muted);">${esc(d.model_name)} · ${d.feature_count} features</p>
            </div>
            <span class="font-mono-num text-xs" style="color: var(--text-muted);">${d.unique_samples.toLocaleString()}</span>
          </div>

          <div class="grid grid-cols-2 gap-3">
            <div class="glass-inset p-3">
              <div class="text-[11px]" style="color: var(--text-muted);">Test Accuracy</div>
              <div class="text-lg font-semibold font-mono-num mt-0.5">${d.test_accuracy.toFixed(2)}%</div>
            </div>
            <div class="glass-inset p-3">
              <div class="text-[11px]" style="color: var(--text-muted);">F1 Score</div>
              <div class="text-lg font-semibold font-mono-num mt-0.5" style="color: var(--safe);">${d.test_f1.toFixed(2)}%</div>
            </div>
          </div>

          <div class="text-xs" style="color: var(--text-secondary);">${esc(d.cv_summary)}</div>
        </div>
      `
      )
      .join("");

    const audit = data.phiusiil_leakage_audit;
    const sim = audit.similarity_index_100;
    $("leakage-panel").innerHTML = `
      <p class="text-xs leading-relaxed" style="color: var(--text-secondary);">${esc(audit.summary)}</p>
      <div class="space-y-3 pt-1">
        <div class="space-y-1.5">
          <div class="flex items-center justify-between text-xs">
            <span>Legitimate (URLSimilarityIndex == 100)</span>
            <span class="font-mono-num font-medium" style="color: var(--safe);">${sim.legitimate_exact_100.toLocaleString()} / ${sim.legitimate_total.toLocaleString()} (100%)</span>
          </div>
          <div class="progress-track">
            <div class="progress-fill" style="width: 100%; background-color: var(--safe);"></div>
          </div>
        </div>
        <div class="space-y-1.5">
          <div class="flex items-center justify-between text-xs">
            <span>Phishing (URLSimilarityIndex == 100)</span>
            <span class="font-mono-num font-medium" style="color: var(--phish);">${sim.phishing_exact_100.toLocaleString()} / ${sim.phishing_total.toLocaleString()} (${sim.phishing_pct.toFixed(2)}%)</span>
          </div>
          <div class="progress-track">
            <div class="progress-fill" style="width: 1.5%; background-color: var(--phish);"></div>
          </div>
        </div>
      </div>
    `;

    const pillCls = ["status-phish", "status-suspicious", "status-safe"];
    $("ablation-cards-grid").innerHTML = audit.ablation_scenarios
      .map(
        (s, i) => `
        <div class="glass-inset p-4 space-y-2.5 flex flex-col justify-between">
          <div class="space-y-1.5">
            <div class="flex items-center justify-between gap-2">
              <span class="text-xs font-mono-num font-medium">${esc(s.scenario)}</span>
              <span class="status-pill ${pillCls[i]}">${esc(s.status)}</span>
            </div>
            <div class="text-xs font-semibold">${esc(s.title)}</div>
            <p class="text-[11.5px] leading-relaxed" style="color: var(--text-secondary);">${esc(s.description)}</p>
          </div>
          <div class="pt-2 hairline-t flex items-center justify-between text-xs font-mono-num">
            <span style="color: var(--text-muted);">${s.features_used} features</span>
            <span class="font-semibold">${s.test_accuracy.toFixed(2)}%</span>
          </div>
        </div>
      `
      )
      .join("");

    $("confusion-matrices-grid").innerHTML = data.datasets
      .map((d) => {
        const cm = d.confusion_matrix;
        return `
          <div class="glass-inset p-4 space-y-3">
            <div class="flex items-center justify-between">
              <span class="text-xs font-semibold">${esc(d.short_name)}</span>
              <span class="text-[11px] font-mono-num" style="color: var(--text-muted);">n = ${cm.test_size.toLocaleString()}</span>
            </div>
            <div class="grid grid-cols-2 gap-2">
              <div class="cm-cell" style="background-color: var(--safe-bg); border-color: var(--safe-border);">
                <div class="text-[11px]" style="color: var(--safe);">TN</div>
                <div class="text-base font-semibold font-mono-num mt-0.5">${cm.tn.toLocaleString()}</div>
              </div>
              <div class="cm-cell" style="background-color: var(--suspicious-bg); border-color: var(--suspicious-border);">
                <div class="text-[11px]" style="color: var(--suspicious);">FP</div>
                <div class="text-base font-semibold font-mono-num mt-0.5">${cm.fp.toLocaleString()}</div>
              </div>
              <div class="cm-cell" style="background-color: var(--phish-bg); border-color: var(--phish-border);">
                <div class="text-[11px]" style="color: var(--phish);">FN</div>
                <div class="text-base font-semibold font-mono-num mt-0.5">${cm.fn.toLocaleString()}</div>
              </div>
              <div class="cm-cell" style="background-color: var(--safe-bg); border-color: var(--safe-border);">
                <div class="text-[11px]" style="color: var(--safe);">TP</div>
                <div class="text-base font-semibold font-mono-num mt-0.5">${cm.tp.toLocaleString()}</div>
              </div>
            </div>
            <div class="flex items-center justify-between text-[11px] font-mono-num" style="color: var(--text-muted);">
              <span>Prec ${d.precision.toFixed(2)}%</span>
              <span>Rec ${d.recall.toFixed(2)}%</span>
              <span>F1 ${d.test_f1.toFixed(2)}%</span>
            </div>
          </div>
        `;
      })
      .join("");

    const xai = data.xai_comparison;
    $("xai-insight-card").innerHTML = `
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <h2 class="text-base font-semibold">${esc(xai.title)}</h2>
        <span class="status-pill status-safe">TreeSHAP Verified</span>
      </div>
      <p class="text-sm leading-relaxed" style="color: var(--text-secondary);">${esc(xai.summary)}</p>
      <div class="grid grid-cols-1 md:grid-cols-3 gap-3 pt-1">
        <div class="glass-inset p-3.5 space-y-1.5">
          <div class="text-xs font-medium">Mendeley Top Drivers</div>
          <div class="text-xs font-mono-num" style="color: var(--text-secondary);">${xai.top_indicators.mendeley.join(", ")}</div>
        </div>
        <div class="glass-inset p-3.5 space-y-1.5">
          <div class="text-xs font-medium">UCI Hybrid Top Drivers</div>
          <div class="text-xs font-mono-num" style="color: var(--text-secondary);">${xai.top_indicators.uci.join(", ")}</div>
        </div>
        <div class="glass-inset p-3.5 space-y-1.5">
          <div class="text-xs font-medium">PhiUSIIL URL Top Drivers</div>
          <div class="text-xs font-mono-num" style="color: var(--text-secondary);">${xai.top_indicators.phiusiil.join(", ")}</div>
        </div>
      </div>
    `;

    renderThesisCharts(data);
  }

  function renderThesisCharts(data) {
    const gridColor = cssVar("--chart-grid");
    const tickColor = cssVar("--chart-tick");
    const labelColor = cssVar("--chart-label");

    const accCtx = $("thesis-accuracy-chart").getContext("2d");
    if (STATE.charts.thesisAccuracy) STATE.charts.thesisAccuracy.destroy();
    STATE.charts.thesisAccuracy = new Chart(accCtx, {
      type: "bar",
      data: {
        labels: data.datasets.map((d) => d.short_name),
        datasets: [
          {
            label: "Accuracy (%)",
            data: data.datasets.map((d) => d.test_accuracy),
            backgroundColor: "rgba(148, 163, 184, 0.72)",
            borderRadius: 6,
          },
          {
            label: "F1 Score (%)",
            data: data.datasets.map((d) => d.test_f1),
            backgroundColor: "rgba(16, 185, 129, 0.85)",
            borderRadius: 6,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { labels: { color: labelColor, font: { family: "Inter", size: 12 } } },
        },
        scales: {
          y: {
            min: 80,
            max: 101,
            grid: { color: gridColor },
            ticks: { color: tickColor, font: { family: "JetBrains Mono", size: 11 }, callback: (v) => `${v}%` },
          },
          x: { grid: { display: false }, ticks: { color: labelColor, font: { family: "Inter", size: 12 } } },
        },
      },
    });

    const ablCtx = $("thesis-ablation-chart").getContext("2d");
    if (STATE.charts.thesisAblation) STATE.charts.thesisAblation.destroy();
    const scenarios = data.phiusiil_leakage_audit.ablation_scenarios;
    STATE.charts.thesisAblation = new Chart(ablCtx, {
      type: "bar",
      data: {
        labels: scenarios.map((s) => `${s.scenario} (${s.features_used}f)`),
        datasets: [
          {
            data: scenarios.map((s) => s.test_accuracy),
            backgroundColor: [
              "rgba(244, 63, 94, 0.85)",
              "rgba(245, 158, 11, 0.85)",
              "rgba(16, 185, 129, 0.88)",
            ],
            borderRadius: 6,
            barThickness: 34,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: { callbacks: { label: (c) => `Accuracy: ${c.parsed.y.toFixed(2)}%` } },
        },
        scales: {
          y: {
            min: 99.0,
            max: 100.05,
            grid: { color: gridColor },
            ticks: { color: tickColor, font: { family: "JetBrains Mono", size: 11 }, callback: (v) => `${v.toFixed(2)}%` },
          },
          x: { grid: { display: false }, ticks: { color: labelColor, font: { family: "Inter", size: 12 } } },
        },
      },
    });
  }

  // -------------------------------------------------------------------------
  // Init
  // -------------------------------------------------------------------------
  function init() {
    let savedTheme = "light";
    try {
      savedTheme = localStorage.getItem("phishguard_theme_v2") || "light";
    } catch {}
    applyTheme(savedTheme);
    lucide.createIcons();

    $("theme-toggle-btn").addEventListener("click", () => {
      applyTheme(STATE.theme === "dark" ? "light" : "dark");
    });

    document.querySelectorAll(".nav-pill").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $("options-toggle-btn").addEventListener("click", (e) => {
      e.stopPropagation();
      setOptionsOpen(!STATE.optionsOpen);
    });
    $("options-popover").addEventListener("click", (e) => e.stopPropagation());
    document.addEventListener("click", () => {
      if (STATE.optionsOpen) setOptionsOpen(false);
    });

    const liveCb = $("live-fetch-checkbox");
    const liveSw = $("live-fetch-switch");
    liveCb.addEventListener("change", syncLiveSwitch);
    liveSw.addEventListener("keydown", (e) => {
      if (e.key === " " || e.key === "Enter") {
        e.preventDefault();
        liveCb.checked = !liveCb.checked;
        syncLiveSwitch();
      }
    });

    $("scan-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const val = $("url-input").value.trim();
      if (val) runSingleScan(val);
    });

    $("fusion-mode").addEventListener("change", () => {
      if (STATE.lastScan) runSingleScan($("url-input").value || STATE.lastScan.url);
    });

    document.querySelectorAll("#shap-model-tabs .segmented-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        STATE.selectedShapModel = btn.dataset.shapModel;
        if (STATE.lastScan) {
          renderModelCards(STATE.lastScan);
          renderShapPanel(STATE.selectedShapModel);
          lucide.createIcons();
        }
      });
    });

    $("drawer-toggle-btn").addEventListener("click", () => {
      STATE.drawerOpen = !STATE.drawerOpen;
      $("technical-drawer").classList.toggle("hidden", !STATE.drawerOpen);
      $("drawer-toggle-btn").setAttribute("aria-expanded", STATE.drawerOpen ? "true" : "false");
      $("drawer-chevron").style.transform = STATE.drawerOpen ? "rotate(180deg)" : "rotate(0deg)";
    });

    document.querySelectorAll("#drawer-model-tabs .segmented-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        renderDrawerTable(btn.dataset.drawerModel, $("features-search").value);
      });
    });

    $("features-search").addEventListener("input", (e) => {
      renderDrawerTable(STATE.selectedDrawerModel, e.target.value);
    });

    $("export-json-btn").addEventListener("click", exportJson);
    $("export-pdf-btn").addEventListener("click", printReport);
  }

  document.addEventListener("DOMContentLoaded", init);
})();
