/* PhishGuard XAI — Mobile-First Liquid Glass Controller (Default: বাংলা | EN) */

(() => {
  "use strict";

  const I18N = window.PhishGuardI18n;

  const STATE = {
    theme: "light",
    lang: "bn",
    activeTab: "scanner", // "scanner" | "analysis"
    scanMode: "url",      // "url" | "sms" | "qr"
    lastScan: null,
    lastSms: null,
    selectedSmsIndex: 0,
    selectedShapModel: "phiusiil",
    selectedDrawerModel: "phiusiil",
    drawerOpen: false,
    optionsOpen: false,
    analysisData: null,
    qrStream: null,
    qrRafId: null,
    charts: {
      shap: null,
      analysisAccuracy: null,
      analysisAblation: null,
    },
  };

  const $ = (id) => document.getElementById(id);
  const t = (key) => I18N.t(key, STATE.lang);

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

  function fmtPct(prob) {
    if (prob === null || prob === undefined || Number.isNaN(prob)) return "—";
    return `${(prob * 100).toFixed(1)}%`;
  }

  function showError(msg) {
    const el = $("scan-error");
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function clearError() {
    $("scan-error").classList.add("hidden");
  }

  // -------------------------------------------------------------------------
  // Language (Default বাংলা | EN) & Theme (Default Light | Dark)
  // -------------------------------------------------------------------------
  function applyLanguage(lang) {
    STATE.lang = lang === "en" ? "en" : "bn";
    document.documentElement.setAttribute("lang", STATE.lang);
    document.title =
      STATE.lang === "bn"
        ? "PhishGuard XAI — ফিশিং ওয়েবসাইট ও লিংক যাচাই"
        : "PhishGuard XAI — Safe Link & Phishing Checker";

    try {
      localStorage.setItem("phishguard_lang_v2", STATE.lang);
    } catch {}

    document.querySelectorAll(".lang-pill").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.lang === STATE.lang);
    });

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = t(el.dataset.i18n);
    });

    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      el.setAttribute("placeholder", t(el.dataset.i18nPlaceholder));
    });

    const camTxt = $("qr-camera-btn-text");
    if (camTxt) {
      camTxt.textContent = STATE.qrStream ? t("qr_camera_stop") : t("qr_camera_start");
    }

    if (STATE.lastSms) renderSmsResults(STATE.lastSms);
    if (STATE.lastScan) renderScanResult(STATE.lastScan);
    if (STATE.analysisData) renderAnalysisDashboard(STATE.analysisData);
  }

  function applyTheme(theme) {
    STATE.theme = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", STATE.theme);
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.setAttribute("content", STATE.theme === "dark" ? "#060A14" : "#EAF0F9");
    }
    try {
      localStorage.setItem("phishguard_theme_v2", STATE.theme);
    } catch {}
    const icon = $("theme-icon");
    if (icon) {
      icon.setAttribute("data-lucide", STATE.theme === "dark" ? "sun" : "moon");
      lucide.createIcons();
    }
    if (STATE.lastScan) renderShapPanel(STATE.selectedShapModel);
    if (STATE.analysisData && STATE.activeTab === "analysis") renderAnalysisCharts(STATE.analysisData);
  }

  // -------------------------------------------------------------------------
  // Navigation & Mode Switching
  // -------------------------------------------------------------------------
  function switchTab(tab) {
    STATE.activeTab = tab;
    if (tab !== "scanner") stopQrCamera();
    document.querySelectorAll(".nav-pill").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tab);
    });
    ["scanner", "analysis"].forEach((name) => {
      const el = $(`tab-${name}`);
      if (el) el.classList.toggle("hidden", name !== tab);
    });
    if (tab === "analysis") {
      if (!STATE.analysisData) loadProjectAnalysis();
      else renderAnalysisCharts(STATE.analysisData);
    }
  }

  function switchScanMode(mode) {
    STATE.scanMode = mode;
    if (mode !== "qr") stopQrCamera();
    clearError();
    document.querySelectorAll("#scan-mode-tabs .segmented-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.scanMode === mode);
    });
    ["url", "sms", "qr"].forEach((m) => {
      const panel = $(`mode-panel-${m}`);
      if (panel) panel.classList.toggle("hidden", m !== mode);
    });
  }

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
  // URL Scan
  // -------------------------------------------------------------------------
  async function runSingleScan(url, opts = {}) {
    clearError();
    setOptionsOpen(false);

    const btn = $("scan-btn");
    const btnText = $("scan-btn-text");
    btn.disabled = true;
    btnText.innerHTML = `<span class="spinner"></span><span>${esc(t("scanning_btn"))}</span>`;

    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: url.trim(),
          fusion_mode: $("fusion-mode").value,
          live_fetch: opts.live_fetch !== undefined ? opts.live_fetch : $("live-fetch-checkbox").checked,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `Scan failed (HTTP ${res.status})`);
      STATE.lastScan = data;
      renderScanResult(data);
    } catch (err) {
      showError(err.message || "Could not analyze URL.");
    } finally {
      btn.disabled = false;
      btnText.textContent = t("scan_btn");
    }
  }

  // -------------------------------------------------------------------------
  // SMS Link Scanner
  // -------------------------------------------------------------------------
  async function runSmsScan(message) {
    clearError();
    const btn = $("sms-scan-btn");
    const txt = $("sms-scan-btn-text");
    btn.disabled = true;
    txt.innerHTML = `<span class="spinner"></span><span>${esc(t("sms_scanning_btn"))}</span>`;

    try {
      const res = await fetch("/api/analyze-sms", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          message: message.trim(),
          fusion_mode: $("fusion-mode").value,
          live_fetch: false,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `SMS scan failed (HTTP ${res.status})`);
      STATE.lastSms = data;
      STATE.selectedSmsIndex = 0;
      renderSmsResults(data);

      if (data.links && data.links.length > 0) {
        let worstIdx = 0;
        data.links.forEach((lk, idx) => {
          if (lk.fused_probability > data.links[worstIdx].fused_probability) worstIdx = idx;
        });
        STATE.selectedSmsIndex = worstIdx;
        renderSmsResults(data);
        STATE.lastScan = data.links[worstIdx].analysis;
        renderScanResult(STATE.lastScan);
      }
    } catch (err) {
      showError(err.message || "Could not scan SMS message.");
    } finally {
      btn.disabled = false;
      txt.textContent = t("sms_scan_btn");
    }
  }

  function renderSmsResults(data) {
    const card = $("sms-results-card");
    card.classList.remove("hidden");

    const count = data.links_found || 0;
    const countText =
      count === 0
        ? t("sms_no_links")
        : `${count}${STATE.lang === "bn" ? "" : " "}${count === 1 ? t("sms_link_found_one") : t("sms_links_found")} · ${t("sms_click_hint")}`;
    $("sms-summary-meta").textContent = countText;

    const pillEl = $("sms-overall-pill");
    if (count === 0) {
      pillEl.className = "status-pill status-neutral";
      pillEl.textContent = STATE.lang === "bn" ? data.overall_risk_level_bn : data.overall_risk_level;
      $("sms-highlighted-preview").textContent = data.message;
      $("sms-links-list").innerHTML = "";
      return;
    }

    const pill = I18N.statusPill(data.overall_risk_level, STATE.lang);
    pillEl.className = `status-pill ${pill.cls}`;
    pillEl.textContent = `${pill.label} (${fmtPct(data.max_probability)})`;

    // Safe single-pass inline span highlighting
    const msgText = String(data.message || "");
    const spans = data.links
      .filter((lk) => Number.isInteger(lk.start) && Number.isInteger(lk.end) && lk.end > lk.start)
      .slice()
      .sort((a, b) => a.start - b.start);

    let outHtml = "";
    let cursor = 0;
    spans.forEach((lk) => {
      if (lk.start < cursor) return;
      outHtml += esc(msgText.slice(cursor, lk.start));
      const tokenText = esc(msgText.slice(lk.start, lk.end));
      const badgeColor = riskColor(lk.fused_probability);
      outHtml += `<span class="font-mono-num px-1.5 py-0.5 rounded" style="background:${badgeColor}20; color:${badgeColor}; border:1px solid ${badgeColor}44;">${tokenText}</span>`;
      cursor = lk.end;
    });
    outHtml += esc(msgText.slice(cursor));
    $("sms-highlighted-preview").innerHTML = outHtml;

    $("sms-links-list").innerHTML = data.links
      .map((lk, idx) => {
        const p = I18N.statusPill(lk.risk_level, STATE.lang);
        const col = riskColor(lk.fused_probability);
        const selectedCls = idx === STATE.selectedSmsIndex ? "selected-link" : "";
        const shortenerTag = lk.is_shortener
          ? `<span class="status-pill status-suspicious">${esc(t("sms_shortener_tag"))}</span>`
          : "";
        return `
          <button type="button" class="sms-link-chip ${selectedCls}" data-sms-idx="${idx}">
            <div class="min-w-0 flex-1 space-y-0.5">
              <div class="font-mono-num text-xs font-medium truncate" style="color: var(--text-primary);">${esc(lk.normalized_url)}</div>
              <div class="text-[11px]" style="color: var(--text-muted);">
                ${esc(STATE.lang === "bn" ? lk.consensus_label_bn : lk.consensus_label)}
              </div>
            </div>
            <div class="flex items-center gap-2 shrink-0">
              ${shortenerTag}
              <span class="font-mono-num text-xs font-semibold" style="color:${col};">${fmtPct(lk.fused_probability)}</span>
              <span class="status-pill ${p.cls}">${esc(p.label)}</span>
            </div>
          </button>
        `;
      })
      .join("");

    $("sms-links-list").querySelectorAll(".sms-link-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.dataset.smsIdx);
        STATE.selectedSmsIndex = idx;
        renderSmsResults(STATE.lastSms);
        STATE.lastScan = STATE.lastSms.links[idx].analysis;
        renderScanResult(STATE.lastScan);
      });
    });
  }

  // -------------------------------------------------------------------------
  // QR Code Scanner (Upload Image + Live Camera via jsQR — NEVER auto-opens)
  // -------------------------------------------------------------------------
  function extractUrlFromQrPayload(payload) {
    const trimmed = (payload || "").trim();
    if (!trimmed) return null;
    if (/^(WIFI:|BEGIN:VCARD|MATMSG:|SMSTO:|TEL:|MAILTO:)/i.test(trimmed)) return null;
    if (/^https?:\/\/\S+/i.test(trimmed)) {
      return trimmed.split(/\s+/)[0].replace(/[.,!?;:'")\]}»।॥]+$/, "");
    }
    const match = trimmed.match(
      /(https?:\/\/[^\s<>\"'\)\]]+|www\.(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,12}(?:\/[^\s<>\"'\)\]]*)?|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{2,5})?(?:\/[^\s<>\"'\)\]]*)?|\b(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,12}(?::\d{2,5})?(?:\/[^\s<>\"'\)\]]*)?)/i
    );
    return match ? match[0].replace(/[.,!?;:'")\]}»।॥]+$/, "") : null;
  }

  function handleDecodedQr(rawText) {
    stopQrCamera();
    clearError();
    $("qr-decoded-box").classList.remove("hidden");
    $("qr-decoded-text").textContent = rawText;

    const extractedUrl = extractUrlFromQrPayload(rawText);
    const noteEl = $("qr-decoded-note");
    if (extractedUrl) {
      noteEl.classList.add("hidden");
      $("url-input").value = extractedUrl;
      runSingleScan(extractedUrl);
    } else {
      noteEl.textContent = t("qr_no_url_note");
      noteEl.classList.remove("hidden");
    }
  }

  function decodeQrImageFile(file) {
    clearError();
    if (typeof window.jsQR !== "function") {
      showError("QR decoder library (jsQR) failed to load.");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const canvas = $("qr-canvas");
        const ctx = canvas.getContext("2d", { willReadFrequently: true });
        const maxDim = 1200;
        const scale = Math.min(1, maxDim / Math.max(img.width, img.height));
        canvas.width = Math.max(1, Math.round(img.width * scale));
        canvas.height = Math.max(1, Math.round(img.height * scale));
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const code = window.jsQR(imgData.data, imgData.width, imgData.height, {
          inversionAttempts: "attemptBoth",
        });
        if (code && code.data) {
          handleDecodedQr(code.data);
        } else {
          showError(t("qr_not_found"));
        }
      };
      img.onerror = () => showError(t("qr_not_found"));
      img.src = reader.result;
    };
    reader.readAsDataURL(file);
  }

  async function toggleQrCamera() {
    if (STATE.qrStream) {
      stopQrCamera();
      return;
    }
    clearError();
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      showError(t("qr_camera_denied"));
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: "environment" },
      });
      STATE.qrStream = stream;
      const video = $("qr-video");
      video.srcObject = stream;
      await video.play();
      $("qr-camera-wrap").classList.remove("hidden");
      $("qr-camera-btn-text").textContent = t("qr_camera_stop");
      scanQrCameraLoop();
    } catch {
      showError(t("qr_camera_denied"));
    }
  }

  function scanQrCameraLoop() {
    if (!STATE.qrStream) return;
    const video = $("qr-video");
    const canvas = $("qr-canvas");
    if (video.readyState === video.HAVE_ENOUGH_DATA && typeof window.jsQR === "function") {
      canvas.width = video.videoWidth;
      canvas.height = video.videoHeight;
      const ctx = canvas.getContext("2d", { willReadFrequently: true });
      ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
      const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = window.jsQR(imgData.data, imgData.width, imgData.height, {
        inversionAttempts: "dontInvert",
      });
      if (code && code.data) {
        handleDecodedQr(code.data);
        return;
      }
    }
    STATE.qrRafId = requestAnimationFrame(scanQrCameraLoop);
  }

  function stopQrCamera() {
    if (STATE.qrRafId) {
      cancelAnimationFrame(STATE.qrRafId);
      STATE.qrRafId = null;
    }
    if (STATE.qrStream) {
      STATE.qrStream.getTracks().forEach((tr) => tr.stop());
      STATE.qrStream = null;
    }
    const wrap = $("qr-camera-wrap");
    if (wrap) wrap.classList.add("hidden");
    const txt = $("qr-camera-btn-text");
    if (txt) txt.textContent = t("qr_camera_start");
  }

  // -------------------------------------------------------------------------
  // Verdict, 3-Model Cards, SHAP & Drawer Rendering
  // -------------------------------------------------------------------------
  function renderScanResult(data) {
    $("scanner-empty").classList.add("hidden");
    $("scanner-results").classList.remove("hidden");

    const isBn = STATE.lang === "bn";
    const prob = data.fused_probability;
    const color = riskColor(prob);
    const pill = I18N.statusPill(data.risk_level, STATE.lang);

    const accentLine = $("verdict-accent-line");
    if (accentLine) accentLine.style.backgroundColor = color;

    const pillEl = $("verdict-pill");
    pillEl.className = `status-pill ${pill.cls}`;
    pillEl.textContent = pill.label;

    $("verdict-title").textContent = I18N.verdictTitle(data.risk_level, STATE.lang);
    $("verdict-summary").textContent = isBn
      ? data.verdict_summary_bn || data.verdict_summary || ""
      : data.verdict_summary || "";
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
    $("verdict-consensus").textContent = isBn
      ? data.consensus_label_bn || data.consensus_label
      : data.consensus_label;

    const banner = $("disagreement-banner");
    const note = data.disagreement_note;
    if (note) {
      $("disagreement-title").textContent = isBn ? note.title_bn || note.title : note.title;
      $("disagreement-message").textContent = isBn ? note.message_bn || note.message : note.message;
      banner.classList.remove("hidden");
    } else {
      banner.classList.add("hidden");
    }

    const diag = data.live_diagnostics || {};
    let netTag = isBn ? "দ্রুত লিংক যাচাই" : "Fast Link Check";
    if (diag.live_fetch_enabled) {
      if (diag.ssl_verified) netTag = isBn ? "HTTPS লক যাচাইকৃত" : "HTTPS Lock Verified";
      else if (diag.dns_resolved === false) netTag = isBn ? "সাইট অফলাইন" : "Site Unreachable";
      else netTag = isBn ? "HTTPS লক অযাচাইকৃত" : "Unverified TLS";
    } else if (data.url.startsWith("https://")) {
      netTag = isBn ? "HTTPS সংযোগ" : "HTTPS Link";
    } else {
      netTag = isBn ? "অনিরাপদ HTTP" : "Unencrypted HTTP";
    }

    const fusionTxt = I18N.fusionLabel(data.fusion_mode, STATE.lang);
    $("verdict-meta-strip").textContent = isBn
      ? `পদ্ধতি: ${fusionTxt} · সময়: ${Math.round(data.latency_ms)} ms · ${netTag}`
      : `Mode: ${fusionTxt} · Time: ${Math.round(data.latency_ms)} ms · ${netTag}`;

    renderModelCards(data);
    renderShapPanel(STATE.selectedShapModel);
    renderDrawerContent(data);
    lucide.createIcons();
  }

  function renderModelCards(data) {
    const isBn = STATE.lang === "bn";
    const grid = $("model-cards-grid");
    const order = ["mendeley", "uci", "phiusiil"];

    grid.innerHTML = order
      .map((key) => {
        const m = data.models[key];
        const prob = m.phishing_probability;
        const barColor = m.is_phishing ? "#F43F5E" : "#10B981";
        const pill = I18N.statusPill(m.prediction, STATE.lang);
        const weightPct = ((data.fusion_weights[key] || 0) * 100).toFixed(1);
        const isActive = STATE.selectedShapModel === key;
        const mName = isBn ? m.name_bn || m.name : m.name;
        const mSub = isBn ? m.short_subtitle_bn || m.short_subtitle : m.short_subtitle;

        return `
          <div class="model-card ${isActive ? "active-model" : ""}" data-select-model="${key}">
            <div class="flex items-center justify-between gap-2">
              <div class="flex items-center gap-1.5 min-w-0">
                <span class="text-sm font-semibold truncate">${esc(mName)}</span>
                <button type="button" class="info-trigger no-print" aria-label="Model details" onclick="event.stopPropagation()">
                  <i data-lucide="info" class="w-3.5 h-3.5"></i>
                  <div class="info-tooltip font-mono-num">
                    <div><strong>${esc(m.algorithm)}</strong></div>
                    <div>Acc: ${(m.test_accuracy * 100).toFixed(2)}% · F1: ${(m.test_f1 * 100).toFixed(2)}%</div>
                    <div>Weight: ${weightPct}% · ${m.latency_ms.toFixed(0)} ms</div>
                  </div>
                </button>
              </div>
              <span class="status-pill ${pill.cls}">${esc(pill.label)}</span>
            </div>

            <div class="mt-4 sm:mt-5 space-y-2.5">
              <div class="text-2xl font-semibold font-mono-num" style="color: ${barColor};">${fmtPct(prob)}</div>
              <div class="progress-track">
                <div class="progress-fill" style="width: ${Math.max(2, prob * 100).toFixed(1)}%; background-color: ${barColor};"></div>
              </div>
            </div>

            <div class="mt-3.5 text-xs" style="color: var(--text-muted);">${esc(mSub)}</div>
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
    const isBn = STATE.lang === "bn";

    document.querySelectorAll("#shap-model-tabs .segmented-tab").forEach((btn) => {
      const k = btn.dataset.shapModel;
      btn.classList.toggle("active", k === modelKey);
      const mObj = STATE.lastScan.models[k];
      if (mObj) btn.textContent = isBn ? mObj.name_bn || mObj.name : mObj.name;
    });

    const m = STATE.lastScan.models[modelKey];
    const shap = m.shap;
    if (!shap) return;

    const reasons = shap.top_contributors.slice(0, 5);
    $("shap-reasons-list").innerHTML = reasons
      .map((item) => {
        const isPhish = item.shap_value >= 0;
        const dotColor = isPhish ? "#F43F5E" : "#10B981";
        const lbl = isBn ? item.display_name_bn || item.display_name : item.display_name;
        const exp = isBn ? item.explanation_bn || item.explanation : item.explanation;
        return `
          <li class="flex items-start gap-2.5 text-[13px] leading-relaxed">
            <span class="w-2 h-2 rounded-full mt-2 shrink-0" style="background-color: ${dotColor};"></span>
            <span style="color: var(--text-secondary);">
              <strong class="font-medium" style="color: var(--text-primary);">${esc(lbl)}:</strong>
              ${esc(exp)}
            </span>
          </li>
        `;
      })
      .join("");

    const items = shap.top_contributors.slice(0, 6);
    const labels = items.map((c) => (isBn ? c.display_name_bn || c.display_name : c.display_name));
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
        animation: { duration: 280 },
        layout: { padding: { left: 2, right: 10, top: 4, bottom: 4 } },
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
                  `SHAP: ${sign}${c.shap_value.toFixed(4)}`,
                  `${t("drawer_col_val")}: ${c.value}`,
                  c.shap_value >= 0 ? t("shap_pushes_phish") : t("shap_pulls_legit"),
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
              font: { family: "Inter, Noto Sans Bengali", size: 11.5 },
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
    const isBn = STATE.lang === "bn";
    document.querySelectorAll("#drawer-model-tabs .segmented-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.drawerModel === modelKey);
    });
    const feats = STATE.lastScan.models[modelKey].extracted_features || [];
    const q = (query || "").trim().toLowerCase();
    const filtered = q
      ? feats.filter(
          (f) =>
            f.display_name.toLowerCase().includes(q) ||
            (f.display_name_bn || "").toLowerCase().includes(q) ||
            f.feature.toLowerCase().includes(q)
        )
      : feats;

    $("features-table-body").innerHTML = filtered
      .map(
        (f) => `
        <tr>
          <td>${esc(isBn ? f.display_name_bn || f.display_name : f.display_name)}</td>
          <td class="font-mono-num text-xs" style="color: var(--text-secondary);">${esc(f.feature)}</td>
          <td class="text-right font-mono-num text-xs font-medium">${esc(f.value)}</td>
        </tr>
      `
      )
      .join("");
  }

  // -------------------------------------------------------------------------
  // Export JSON & Standalone Print/PDF Report
  // -------------------------------------------------------------------------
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
      btn.innerHTML = `<i data-lucide="check" class="w-3.5 h-3.5"></i><span>${esc(t("exported_json"))}</span>`;
      lucide.createIcons();
      setTimeout(() => {
        btn.innerHTML = `<i data-lucide="download" class="w-3.5 h-3.5"></i><span data-i18n="export_json">${esc(t("export_json"))}</span>`;
        lucide.createIcons();
      }, 1800);
    }
  }

  function buildPrintableReportHtml(data) {
    const isBn = STATE.lang === "bn";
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
            <td><strong>${esc(isBn ? m.name_bn || m.name : m.name)}</strong><div class="sub">${esc(m.algorithm)}</div></td>
            <td><span class="pill" style="color:${col}; border-color:${col}44; background:${col}14;">${esc(isBn ? m.prediction_bn || m.prediction : m.prediction)}</span></td>
            <td class="num" style="color:${col}; font-weight:600;">${fmtPct(m.phishing_probability)}</td>
            <td class="num">${wPct}%</td>
            <td class="num">${(m.test_accuracy * 100).toFixed(2)}%</td>
          </tr>
        `;
      })
      .join("");

    const reasonsHtml = (activeModel.shap?.top_contributors || [])
      .slice(0, 5)
      .map((item) => {
        const col = item.shap_value >= 0 ? "#E11D48" : "#059669";
        const sign = item.shap_value >= 0 ? "+" : "";
        const lbl = isBn ? item.display_name_bn || item.display_name : item.display_name;
        const exp = isBn ? item.explanation_bn || item.explanation : item.explanation;
        return `
          <li>
            <span class="dot" style="background:${col};"></span>
            <div><strong>${esc(lbl)}</strong> <span class="mono" style="color:${col};">(${sign}${item.shap_value.toFixed(4)})</span> — ${esc(exp)}</div>
          </li>
        `;
      })
      .join("");

    const noteHtml = data.disagreement_note
      ? `<div class="note"><strong>${esc(isBn ? data.disagreement_note.title_bn : data.disagreement_note.title)}:</strong> ${esc(isBn ? data.disagreement_note.message_bn : data.disagreement_note.message)}</div>`
      : "";

    const chartBlock = chartImg
      ? `<div class="chart-box"><img src="${chartImg}" alt="SHAP Chart" /></div>`
      : "";

    return `<!DOCTYPE html>
<html lang="${STATE.lang}">
<head>
  <meta charset="UTF-8" />
  <title>PhishGuard XAI Report — ${esc(safeFilenameHost(data.url))}</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Inter", "Noto Sans Bengali", "Segoe UI", sans-serif; color: #0F172A; margin: 0; padding: 32px; background: #FFFFFF; line-height: 1.55; }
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
        <h1>PhishGuard XAI — ${esc(I18N.verdictTitle(data.risk_level, STATE.lang))}</h1>
        <div class="meta">Multi-Dataset Explainable Phishing Website Detector</div>
      </div>
      <div class="meta mono">${esc(new Date().toLocaleString())}</div>
    </div>

    <div class="verdict-card">
      <div style="flex:1; min-width:0;">
        <span class="pill" style="color:${badgeColor}; border-color:${badgeColor}55; background:${badgeColor}15;">${esc(I18N.statusPill(data.risk_level, STATE.lang).label)}</span>
        <div style="font-size:13px; color:#475569; margin-top:8px;">${esc(isBn ? data.verdict_summary_bn : data.verdict_summary)}</div>
        <div class="url-box mono">${esc(data.url)}</div>
      </div>
      <div class="verdict-score">
        <div class="score-num" style="color:${badgeColor};">${probPct}</div>
        <div class="meta" style="margin-top:4px;">${esc(isBn ? data.consensus_label_bn : data.consensus_label)}</div>
        <div class="meta mono" style="margin-top:2px;">${esc(I18N.fusionLabel(data.fusion_mode, STATE.lang))} · ${Math.round(data.latency_ms)} ms</div>
      </div>
    </div>

    ${noteHtml}

    <h2>${isBn ? "৩টি মডেলের আলাদা ফলাফল" : "3-Model Breakdown"}</h2>
    <table>
      <thead>
        <tr>
          <th>${isBn ? "মডেল" : "Model"}</th>
          <th>${isBn ? "ফলাফল" : "Status"}</th>
          <th class="num">${isBn ? "ঝুঁকির হার" : "Risk Score"}</th>
          <th class="num">${isBn ? "গুরুত্ব" : "Weight"}</th>
          <th class="num">${isBn ? "অ্যাকুরেসি" : "Test Acc"}</th>
        </tr>
      </thead>
      <tbody>${modelRows}</tbody>
    </table>

    <h2>${esc(t("shap_title"))} (${esc(isBn ? activeModel.name_bn || activeModel.name : activeModel.name)})</h2>
    ${chartBlock}
    <ul>${reasonsHtml}</ul>

    <div class="footer mono">
      <span>DNS: ${diag.dns_resolved === null ? "Skipped" : diag.dns_resolved ? "Resolved" : "Failed"} · TLS: ${diag.ssl_verified ? "Verified" : "Unverified/Skipped"} · HTTP: ${diag.http_status ?? "—"}</span>
      <span>PhishGuard XAI</span>
    </div>
  </div>
</body>
</html>`;
  }

  function printReport() {
    if (!STATE.lastScan) return;
    const reportHtml = buildPrintableReportHtml(STATE.lastScan);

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

    try {
      const existing = document.getElementById("pg-print-frame");
      if (existing) existing.remove();
      const iframe = document.createElement("iframe");
      iframe.id = "pg-print-frame";
      iframe.style.cssText = "position:fixed;right:0;bottom:0;width:0;height:0;border:0;";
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
          triggerBlobDownload(
            new Blob([reportHtml], { type: "text/html;charset=utf-8" }),
            `phishguard_report_${safeFilenameHost(STATE.lastScan.url)}.html`
          );
        }
      }, 350);
    } catch {
      triggerBlobDownload(
        new Blob([reportHtml], { type: "text/html;charset=utf-8" }),
        `phishguard_report_${safeFilenameHost(STATE.lastScan.url)}.html`
      );
    }
  }

  // -------------------------------------------------------------------------
  // Tab 2: Project Analysis & Data Audit
  // -------------------------------------------------------------------------
  async function loadProjectAnalysis() {
    try {
      const res = await fetch("/api/thesis-metrics");
      if (!res.ok) throw new Error("Failed to load project analysis metrics");
      const data = await res.json();
      STATE.analysisData = data;
      renderAnalysisDashboard(data);
    } catch (err) {
      console.error(err);
    }
  }

  function renderAnalysisDashboard(data) {
    const isBn = STATE.lang === "bn";
    const featWord = isBn ? "টি ফিচার" : " features";

    $("analysis-dataset-cards").innerHTML = data.datasets
      .map(
        (d) => `
        <div class="glass-card p-5 sm:p-6 space-y-4">
          <div class="flex items-start justify-between gap-2">
            <div>
              <h3 class="text-sm font-semibold">${esc(isBn ? d.name_bn || d.name : d.name)}</h3>
              <p class="text-xs mt-0.5" style="color: var(--text-muted);">${esc(d.model_name)} · ${d.feature_count}${featWord}</p>
            </div>
            <span class="font-mono-num text-xs" style="color: var(--text-muted);">${d.unique_samples.toLocaleString()}</span>
          </div>

          <div class="grid grid-cols-2 gap-3">
            <div class="glass-inset p-3">
              <div class="text-[11px]" style="color: var(--text-muted);">${esc(t("analysis_acc_lbl"))}</div>
              <div class="text-lg font-semibold font-mono-num mt-0.5">${d.test_accuracy.toFixed(2)}%</div>
            </div>
            <div class="glass-inset p-3">
              <div class="text-[11px]" style="color: var(--text-muted);">${esc(t("analysis_f1_lbl"))}</div>
              <div class="text-lg font-semibold font-mono-num mt-0.5" style="color: var(--safe);">${d.test_f1.toFixed(2)}%</div>
            </div>
          </div>

          <div class="text-xs" style="color: var(--text-secondary);">${esc(isBn ? d.cv_summary_bn || d.cv_summary : d.cv_summary)}</div>
        </div>
      `
      )
      .join("");

    const audit = data.phiusiil_leakage_audit;
    const sim = audit.similarity_index_100;
    const legitLeakLbl = isBn ? "নিরাপদ লিংক (URLSimilarityIndex == 100)" : "Safe Links (URLSimilarityIndex == 100)";
    const phishLeakLbl = isBn ? "ফিশিং লিংক (URLSimilarityIndex == 100)" : "Phishing Links (URLSimilarityIndex == 100)";
    $("leakage-panel").innerHTML = `
      <p class="text-xs leading-relaxed" style="color: var(--text-secondary);">${esc(isBn ? audit.summary_bn || audit.summary : audit.summary)}</p>
      <div class="space-y-3 pt-1">
        <div class="space-y-1.5">
          <div class="flex flex-wrap items-center justify-between gap-1 text-xs">
            <span>${esc(legitLeakLbl)}</span>
            <span class="font-mono-num font-medium" style="color: var(--safe);">${sim.legitimate_exact_100.toLocaleString()} / ${sim.legitimate_total.toLocaleString()} (100%)</span>
          </div>
          <div class="progress-track">
            <div class="progress-fill" style="width: 100%; background-color: var(--safe);"></div>
          </div>
        </div>
        <div class="space-y-1.5">
          <div class="flex flex-wrap items-center justify-between gap-1 text-xs">
            <span>${esc(phishLeakLbl)}</span>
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
              <span class="status-pill ${pillCls[i]}">${esc(isBn ? s.status_bn || s.status : s.status)}</span>
            </div>
            <div class="text-xs font-semibold">${esc(isBn ? s.title_bn || s.title : s.title)}</div>
            <p class="text-[11.5px] leading-relaxed" style="color: var(--text-secondary);">${esc(isBn ? s.description_bn || s.description : s.description)}</p>
          </div>
          <div class="pt-2 hairline-t flex items-center justify-between text-xs font-mono-num">
            <span style="color: var(--text-muted);">${s.features_used}${featWord}</span>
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
    const d1Lbl = isBn ? "Mendeley প্রধান ফিচার" : "Mendeley Top Signals";
    const d2Lbl = isBn ? "UCI Hybrid প্রধান ফিচার" : "UCI Hybrid Top Signals";
    const d3Lbl = isBn ? "PhiUSIIL প্রধান ফিচার" : "PhiUSIIL Top Signals";
    $("xai-insight-card").innerHTML = `
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <h2 class="text-base font-semibold">${esc(isBn ? xai.title_bn || xai.title : xai.title)}</h2>
        <span class="status-pill status-safe">${esc(t("analysis_xai_pill"))}</span>
      </div>
      <p class="text-sm leading-relaxed" style="color: var(--text-secondary);">${esc(isBn ? xai.summary_bn || xai.summary : xai.summary)}</p>
      <div class="grid grid-cols-1 md:grid-cols-3 gap-3 pt-1">
        <div class="glass-inset p-3.5 space-y-1.5">
          <div class="text-xs font-medium">${esc(d1Lbl)}</div>
          <div class="text-xs font-mono-num break-words" style="color: var(--text-secondary);">${xai.top_indicators.mendeley.join(", ")}</div>
        </div>
        <div class="glass-inset p-3.5 space-y-1.5">
          <div class="text-xs font-medium">${esc(d2Lbl)}</div>
          <div class="text-xs font-mono-num break-words" style="color: var(--text-secondary);">${xai.top_indicators.uci.join(", ")}</div>
        </div>
        <div class="glass-inset p-3.5 space-y-1.5">
          <div class="text-xs font-medium">${esc(d3Lbl)}</div>
          <div class="text-xs font-mono-num break-words" style="color: var(--text-secondary);">${xai.top_indicators.phiusiil.join(", ")}</div>
        </div>
      </div>
    `;

    renderAnalysisCharts(data);
  }

  function renderAnalysisCharts(data) {
    const gridColor = cssVar("--chart-grid");
    const tickColor = cssVar("--chart-tick");
    const labelColor = cssVar("--chart-label");

    const accCtx = $("analysis-accuracy-chart").getContext("2d");
    if (STATE.charts.analysisAccuracy) STATE.charts.analysisAccuracy.destroy();
    STATE.charts.analysisAccuracy = new Chart(accCtx, {
      type: "bar",
      data: {
        labels: data.datasets.map((d) => d.short_name),
        datasets: [
          {
            label: t("analysis_acc_lbl"),
            data: data.datasets.map((d) => d.test_accuracy),
            backgroundColor: "rgba(148, 163, 184, 0.72)",
            borderRadius: 6,
          },
          {
            label: t("analysis_f1_lbl"),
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
          legend: { labels: { color: labelColor, font: { family: "Inter, Noto Sans Bengali", size: 12 } } },
        },
        scales: {
          y: {
            min: 80,
            max: 101,
            grid: { color: gridColor },
            ticks: { color: tickColor, font: { family: "JetBrains Mono", size: 11 }, callback: (v) => `${v}%` },
          },
          x: { grid: { display: false }, ticks: { color: labelColor, font: { family: "Inter", size: 11.5 } } },
        },
      },
    });

    const ablCtx = $("analysis-ablation-chart").getContext("2d");
    if (STATE.charts.analysisAblation) STATE.charts.analysisAblation.destroy();
    const scenarios = data.phiusiil_leakage_audit.ablation_scenarios;
    STATE.charts.analysisAblation = new Chart(ablCtx, {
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
            barThickness: 32,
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
          x: { grid: { display: false }, ticks: { color: labelColor, font: { family: "Inter", size: 11.5 } } },
        },
      },
    });
  }

  // -------------------------------------------------------------------------
  // Init (Default: Light Mode + বাংলা)
  // -------------------------------------------------------------------------
  function init() {
    let savedTheme = "light";
    let savedLang = "bn";
    try {
      savedTheme = localStorage.getItem("phishguard_theme_v2") || "light";
      savedLang = localStorage.getItem("phishguard_lang_v2") || "bn";
    } catch {}
    applyTheme(savedTheme);
    applyLanguage(savedLang);
    lucide.createIcons();

    $("theme-toggle-btn").addEventListener("click", () => {
      applyTheme(STATE.theme === "dark" ? "light" : "dark");
    });

    document.querySelectorAll(".lang-pill").forEach((btn) => {
      btn.addEventListener("click", () => applyLanguage(btn.dataset.lang));
    });

    document.querySelectorAll(".nav-pill").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    document.querySelectorAll("#scan-mode-tabs .segmented-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchScanMode(btn.dataset.scanMode));
    });

    // Scan Options Popover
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

    // URL form
    $("scan-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const val = $("url-input").value.trim();
      if (val) runSingleScan(val);
    });

    $("fusion-mode").addEventListener("change", () => {
      if (STATE.lastScan && STATE.scanMode === "url") {
        runSingleScan($("url-input").value || STATE.lastScan.url);
      }
    });

    // SMS form & sample button
    $("sms-sample-btn").addEventListener("click", () => {
      const sample = t("sms_sample_text");
      $("sms-input").value = sample;
      runSmsScan(sample);
    });

    $("sms-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const msg = $("sms-input").value.trim();
      if (msg) runSmsScan(msg);
    });

    // QR dropzone & camera
    const qrDz = $("qr-dropzone");
    const qrInput = $("qr-file-input");
    qrDz.addEventListener("click", () => qrInput.click());
    qrInput.addEventListener("change", () => {
      if (qrInput.files && qrInput.files[0]) decodeQrImageFile(qrInput.files[0]);
    });
    qrDz.addEventListener("dragover", (e) => {
      e.preventDefault();
      qrDz.classList.add("drag-over");
    });
    qrDz.addEventListener("dragleave", () => qrDz.classList.remove("drag-over"));
    qrDz.addEventListener("drop", (e) => {
      e.preventDefault();
      qrDz.classList.remove("drag-over");
      if (e.dataTransfer.files && e.dataTransfer.files[0]) decodeQrImageFile(e.dataTransfer.files[0]);
    });
    $("qr-camera-btn").addEventListener("click", toggleQrCamera);

    // SHAP tabs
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

    // Technical Drawer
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
