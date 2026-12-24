/* PhishGuard XAI — Extension Popup Controller (EN / বাংলা) */

(() => {
  "use strict";

  const COPY = {
    en: {
      loading: "Analyzing current tab...",
      skipped: "System or local page — protection not needed here.",
      paused: "Auto-scanning is paused. Toggle below or click Re-scan.",
      offline: "Cannot reach PhishGuard backend. Check API URL or start uvicorn.",
      shapTitle: "Top 3 SHAP Drivers",
      autoscan: "Auto-Scan Pages",
      rescan: "Re-scan",
      apiLabel: "Backend API URL",
      safe: "SAFE",
      suspicious: "SUSPICIOUS",
      phishing: "HIGH RISK PHISHING",
    },
    bn: {
      loading: "বর্তমান পেজ যাচাই করা হচ্ছে...",
      skipped: "লোকাল বা ব্রাউজার সিস্টেম পেজ — স্ক্যানের প্রয়োজন নেই।",
      paused: "অটো-স্ক্যান বন্ধ আছে। চালু করুন অথবা আবার স্ক্যান চাপুন।",
      offline: "PhishGuard সার্ভারে সংযোগ করা যাচ্ছে না। API URL বা সার্ভার চেক করুন।",
      shapTitle: "শীর্ষ ৩টি SHAP কারণ",
      autoscan: "অটো-স্ক্যান চালু",
      rescan: "আবার স্ক্যান",
      apiLabel: "ব্যাকএন্ড API URL",
      safe: "নিরাপদ",
      suspicious: "সন্দেহজনক",
      phishing: "উচ্চ ঝুঁকিপূর্ণ ফিশিং",
    },
  };

  let currentLang = "bn";
  let activeTab = null;
  let lastPayload = null;

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function applyStaticCopy() {
    const c = COPY[currentLang] || COPY.en;
    $("shap-title").textContent = c.shapTitle;
    $("autoscan-label").textContent = c.autoscan;
    $("rescan-btn").textContent = c.rescan;
    $("api-label").textContent = c.apiLabel;
    document.querySelectorAll(".lang-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.lang === currentLang);
    });
    if (lastPayload) renderResponse(lastPayload);
  }

  function showMessage(text) {
    $("loading-state").textContent = text;
    $("loading-state").classList.remove("hidden");
    $("result-state").classList.add("hidden");
    $("shap-card").classList.add("hidden");
    $("status-dot").style.background = "#64748B";
  }

  function renderResponse(resp) {
    lastPayload = resp;
    const c = COPY[currentLang] || COPY.en;
    const isBn = currentLang === "bn";

    if (!resp) {
      showMessage(c.offline);
      return;
    }
    if (resp.skipped) {
      showMessage(c.skipped);
      return;
    }
    if (resp.paused) {
      showMessage(c.paused);
      return;
    }
    if (!resp.ok || !resp.data) {
      showMessage(`${c.offline}${resp.error ? ` (${resp.error})` : ""}`);
      return;
    }

    const d = resp.data;
    const prob = d.fused_probability || 0;
    const pct = `${(prob * 100).toFixed(1)}%`;

    let pillCls = "pill-safe";
    let pillTxt = c.safe;
    let accent = "#10B981";
    if (d.risk_level === "High Risk Phishing") {
      pillCls = "pill-risk";
      pillTxt = c.phishing;
      accent = "#F43F5E";
    } else if (d.risk_level === "Suspicious") {
      pillCls = "pill-warn";
      pillTxt = c.suspicious;
      accent = "#F59E0B";
    }

    $("loading-state").classList.add("hidden");
    $("result-state").classList.remove("hidden");
    $("status-dot").style.background = accent;

    const pill = $("verdict-pill");
    pill.className = `pill ${pillCls}`;
    pill.textContent = pillTxt;
    $("consensus-text").textContent = isBn ? d.consensus_label_bn || d.consensus_label : d.consensus_label;

    const scoreEl = $("risk-score");
    scoreEl.textContent = pct;
    scoreEl.style.color = accent;
    $("tab-url").textContent = d.url;

    const mOrder = [
      ["mendeley", "Mendeley"],
      ["uci", "UCI Hybrid"],
      ["phiusiil", "PhiUSIIL"],
    ];
    $("models-grid").innerHTML = mOrder
      .map(([k, lbl]) => {
        const m = d.models[k];
        const col = m.is_phishing ? "#E11D48" : "#059669";
        return `
          <div class="m-chip">
            <div class="m-name">${lbl}</div>
            <div class="m-val mono" style="color:${col};">${(m.phishing_probability * 100).toFixed(0)}%</div>
          </div>
        `;
      })
      .join("");

    const drivers = resp.topDrivers || [];
    if (drivers.length) {
      $("shap-card").classList.remove("hidden");
      $("shap-list").innerHTML = drivers
        .slice(0, 3)
        .map((item) => {
          const col = item.shap_value >= 0 ? "#E11D48" : "#059669";
          const exp = isBn ? item.explanation_bn || item.explanation : item.explanation;
          return `<li><span class="dot" style="background:${col};"></span><span>${esc(exp)}</span></li>`;
        })
        .join("");
    } else {
      $("shap-card").classList.add("hidden");
    }
  }

  async function loadCurrentTab(force = false) {
    const c = COPY[currentLang] || COPY.en;
    showMessage(c.loading);
    if (!activeTab) return;
    $("rescan-btn").disabled = true;
    try {
      const resp = await chrome.runtime.sendMessage({
        type: force ? "FORCE_RESCAN" : "GET_TAB_VERDICT",
        tabId: activeTab.id,
        url: activeTab.url,
      });
      renderResponse(resp);
    } catch (err) {
      showMessage(`${c.offline} (${err.message})`);
    } finally {
      $("rescan-btn").disabled = false;
    }
  }

  async function init() {
    const stored = await chrome.storage.local.get({
      apiBaseUrl: "http://127.0.0.1:8000",
      autoScanEnabled: true,
      lang: "bn",
    });

    currentLang = stored.lang === "en" ? "en" : "bn";
    $("autoscan-toggle").checked = stored.autoScanEnabled !== false;
    $("api-url-input").value = stored.apiBaseUrl || "http://127.0.0.1:8000";
    applyStaticCopy();

    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    activeTab = tabs[0] || null;

    document.querySelectorAll(".lang-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        currentLang = btn.dataset.lang === "bn" ? "bn" : "en";
        await chrome.storage.local.set({ lang: currentLang });
        applyStaticCopy();
        if (activeTab) {
          chrome.runtime.sendMessage({ type: "SETTINGS_UPDATED", tabId: activeTab.id });
        }
      });
    });

    $("autoscan-toggle").addEventListener("change", async (e) => {
      await chrome.storage.local.set({ autoScanEnabled: e.target.checked });
      if (activeTab) {
        chrome.runtime.sendMessage({ type: "SETTINGS_UPDATED", tabId: activeTab.id });
        if (e.target.checked) loadCurrentTab(false);
      }
    });

    $("api-url-input").addEventListener("change", async (e) => {
      let cleaned = (e.target.value || "").trim().replace(/\/+$/, "");
      if (!/^https?:\/\/.+/.test(cleaned)) {
        cleaned = "http://127.0.0.1:8000";
      }
      e.target.value = cleaned;
      await chrome.storage.local.set({ apiBaseUrl: cleaned });
    });

    $("rescan-btn").addEventListener("click", () => loadCurrentTab(true));

    await loadCurrentTab(false);
  }

  document.addEventListener("DOMContentLoaded", init);
})();
