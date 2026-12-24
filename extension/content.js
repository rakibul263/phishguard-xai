/* PhishGuard XAI — Isolated Shadow DOM Top Warning Banner */

(() => {
  "use strict";

  const HOST_ID = "phishguard-xai-banner-host";

  function removeBanner() {
    const existing = document.getElementById(HOST_ID);
    if (existing) existing.remove();
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function renderBanner(payload) {
    removeBanner();

    const isBn = payload.lang === "bn";
    const isHigh = payload.risk_level === "High Risk Phishing";
    const accent = isHigh ? "#F43F5E" : "#F59E0B";
    const pct = `${(Number(payload.fused_probability || 0) * 100).toFixed(1)}%`;

    const title = isBn
      ? isHigh
        ? "উচ্চ ঝুঁকিপূর্ণ ফিশিং সতর্কতা"
        : "সন্দেহজনক ওয়েবসাইট সতর্কতা"
      : isHigh
        ? "High Risk Phishing Detected"
        : "Suspicious Website Warning";

    const backText = isBn ? "নিরাপদে ফিরে যান" : "Go Back Safely";
    const dismissText = isBn ? "বন্ধ করুন" : "Dismiss";

    const reasonsHtml = (payload.reasons || [])
      .slice(0, 2)
      .map((r) => {
        const text = isBn ? r.explanation_bn || r.explanation : r.explanation;
        return `<li>${esc(text)}</li>`;
      })
      .join("");

    const host = document.createElement("div");
    host.id = HOST_ID;
    host.style.cssText =
      "all: initial; position: fixed; top: 14px; left: 50%; transform: translateX(-50%); z-index: 2147483647; width: min(760px, calc(100vw - 24px));";

    const shadow = host.attachShadow({ mode: "open" });
    shadow.innerHTML = `
      <style>
        * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Inter", "Noto Sans Bengali", "Segoe UI", sans-serif; }
        .bar {
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 16px;
          padding: 14px 18px;
          border-radius: 16px;
          background: rgba(15, 23, 42, 0.92);
          backdrop-filter: blur(22px) saturate(180%);
          -webkit-backdrop-filter: blur(22px) saturate(180%);
          border: 1px solid ${accent}66;
          box-shadow: inset 0 1px 0 rgba(255,255,255,0.18), 0 18px 40px rgba(0,0,0,0.42);
          color: #F8FAFC;
        }
        .left { min-width: 0; flex: 1; }
        .head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
        .pill {
          display: inline-flex;
          align-items: center;
          padding: 2px 9px;
          border-radius: 999px;
          font-size: 11px;
          font-weight: 600;
          color: ${accent};
          background: ${accent}22;
          border: 1px solid ${accent}55;
        }
        .title { font-size: 13.5px; font-weight: 600; color: #F8FAFC; }
        .score { font-family: ui-monospace, Menlo, monospace; font-size: 12.5px; font-weight: 600; color: ${accent}; }
        ul { margin: 6px 0 0 0; padding-left: 16px; color: #CBD5E1; font-size: 12px; line-height: 1.45; }
        li { margin-bottom: 2px; }
        .actions { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }
        button {
          height: 34px;
          padding: 0 14px;
          border-radius: 999px;
          font-size: 12px;
          font-weight: 600;
          cursor: pointer;
          border: 1px solid transparent;
          transition: opacity 140ms ease;
        }
        button:hover { opacity: 0.9; }
        .btn-back { background: ${accent}; color: #FFFFFF; }
        .btn-dismiss { background: rgba(255,255,255,0.08); color: #E2E8F0; border-color: rgba(255,255,255,0.18); }
        @media (max-width: 600px) {
          .bar { flex-direction: column; align-items: stretch; }
          .actions { justify-content: flex-end; }
        }
      </style>
      <div class="bar" role="alert">
        <div class="left">
          <div class="head">
            <span class="pill">PhishGuard XAI</span>
            <span class="title">${esc(title)}</span>
            <span class="score">${esc(pct)}</span>
          </div>
          ${reasonsHtml ? `<ul>${reasonsHtml}</ul>` : ""}
        </div>
        <div class="actions">
          <button type="button" class="btn-back" id="pg-back">${esc(backText)}</button>
          <button type="button" class="btn-dismiss" id="pg-dismiss">${esc(dismissText)}</button>
        </div>
      </div>
    `;

    shadow.getElementById("pg-back").addEventListener("click", () => {
      if (window.history.length > 1) {
        window.history.back();
      } else {
        window.location.replace("about:blank");
      }
    });

    shadow.getElementById("pg-dismiss").addEventListener("click", removeBanner);

    (document.documentElement || document.body).appendChild(host);
  }

  chrome.runtime.onMessage.addListener((msg) => {
    if (!msg) return;
    if (msg.type === "PHISHGUARD_SHOW_WARNING" && msg.payload) {
      renderBanner(msg.payload);
    } else if (msg.type === "PHISHGUARD_CLEAR_WARNING") {
      removeBanner();
    }
  });
})();
