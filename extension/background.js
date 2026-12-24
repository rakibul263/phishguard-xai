/* PhishGuard XAI — Manifest V3 Background Service Worker */

const DEFAULT_SETTINGS = {
  apiBaseUrl: "http://127.0.0.1:8000",
  autoScanEnabled: true,
  lang: "en",
};

const CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const verdictCache = new Map(); // normalized url -> { data, ts }
const tabVerdicts = new Map();  // tabId -> { url, data, ts }

async function getSettings() {
  const stored = await chrome.storage.local.get(DEFAULT_SETTINGS);
  return {
    apiBaseUrl: (stored.apiBaseUrl || DEFAULT_SETTINGS.apiBaseUrl).replace(/\/+$/, ""),
    autoScanEnabled: stored.autoScanEnabled !== false,
    lang: stored.lang === "bn" ? "bn" : "en",
  };
}

function isScannableUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    const host = (u.hostname || "").toLowerCase();
    if (
      host === "localhost" ||
      host === "127.0.0.1" ||
      host === "0.0.0.0" ||
      host === "::1" ||
      host.endsWith(".local")
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function getTopShapDrivers(result, limit = 3) {
  if (!result || !result.models) return [];
  // Prefer the model that aligns with the fused risk, falling back cleanly
  const preferredOrder =
    result.risk_level === "Safe"
      ? ["uci", "mendeley", "phiusiil"]
      : ["phiusiil", "mendeley", "uci"];

  for (const key of preferredOrder) {
    const m = result.models[key];
    if (m && m.shap && Array.isArray(m.shap.top_contributors) && m.shap.top_contributors.length) {
      return m.shap.top_contributors.slice(0, limit).map((c) => ({
        feature: c.feature,
        display_name: c.display_name,
        display_name_bn: c.display_name_bn || c.display_name,
        value: c.value,
        shap_value: c.shap_value,
        explanation: c.explanation,
        explanation_bn: c.explanation_bn || c.explanation,
      }));
    }
  }
  return [];
}

async function updateTabBadge(tabId, riskLevel) {
  let text = "";
  let color = "#64748B";
  if (riskLevel === "Safe") {
    text = "SAFE";
    color = "#10B981";
  } else if (riskLevel === "Suspicious") {
    text = "WARN";
    color = "#F59E0B";
  } else if (riskLevel === "High Risk Phishing") {
    text = "RISK";
    color = "#F43F5E";
  } else if (riskLevel === "OFF") {
    text = "OFF";
    color = "#64748B";
  }
  try {
    await chrome.action.setBadgeText({ tabId, text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color });
    if (chrome.action.setBadgeTextColor) {
      await chrome.action.setBadgeTextColor({ tabId, color: "#FFFFFF" });
    }
  } catch {
    // Tab may have been closed mid-scan
  }
}

async function analyzeWithCache(url, forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh) {
    const hit = verdictCache.get(url);
    if (hit && now - hit.ts < CACHE_TTL_MS) {
      return hit.data;
    }
  }

  const settings = await getSettings();
  const endpoint = `${settings.apiBaseUrl}/api/analyze`;

  const res = await fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      url,
      fusion_mode: "consensus",
      live_fetch: false,
    }),
  });

  if (!res.ok) {
    throw new Error(`API HTTP ${res.status}`);
  }
  const data = await res.json();
  verdictCache.set(url, { data, ts: now });

  // Prevent unbounded memory growth
  if (verdictCache.size > 250) {
    const oldestKey = verdictCache.keys().next().value;
    if (oldestKey) verdictCache.delete(oldestKey);
  }
  return data;
}

async function notifyContentBanner(tabId, data, lang) {
  if (!data) return;
  const isRisky = data.risk_level === "Suspicious" || data.risk_level === "High Risk Phishing";
  try {
    if (isRisky) {
      await chrome.tabs.sendMessage(tabId, {
        type: "PHISHGUARD_SHOW_WARNING",
        payload: {
          url: data.url,
          risk_level: data.risk_level,
          risk_level_bn: data.risk_level_bn,
          fused_probability: data.fused_probability,
          consensus_label: data.consensus_label,
          consensus_label_bn: data.consensus_label_bn,
          reasons: getTopShapDrivers(data, 2),
          lang,
        },
      });
    } else {
      await chrome.tabs.sendMessage(tabId, { type: "PHISHGUARD_CLEAR_WARNING" });
    }
  } catch {
    // Content script not ready or restricted page
  }
}

async function scanTab(tabId, url, forceRefresh = false) {
  const settings = await getSettings();
  if (!isScannableUrl(url)) {
    await updateTabBadge(tabId, "");
    return { skipped: true, reason: "Non-public or local URL" };
  }
  if (!settings.autoScanEnabled && !forceRefresh) {
    await updateTabBadge(tabId, "OFF");
    return { paused: true };
  }

  try {
    const data = await analyzeWithCache(url, forceRefresh);
    tabVerdicts.set(tabId, { url, data, ts: Date.now() });
    await updateTabBadge(tabId, data.risk_level);
    await notifyContentBanner(tabId, data, settings.lang);
    return { ok: true, data };
  } catch (err) {
    await updateTabBadge(tabId, "");
    return { ok: false, error: err.message || "Backend unreachable" };
  }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const targetUrl = changeInfo.url || (changeInfo.status === "complete" && tab ? tab.url : null);
  if (!targetUrl) return;
  const existing = tabVerdicts.get(tabId);
  if (existing && existing.url === targetUrl && Date.now() - existing.ts < CACHE_TTL_MS) {
    // Already scanned this exact URL on this tab; re-sync badge only
    updateTabBadge(tabId, existing.data.risk_level);
    return;
  }
  scanTab(tabId, targetUrl, false);
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabVerdicts.delete(tabId);
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    const settings = await getSettings();

    if (msg.type === "GET_TAB_VERDICT") {
      const { tabId, url } = msg;
      const existing = tabVerdicts.get(tabId);
      if (existing && existing.url === url && Date.now() - existing.ts < CACHE_TTL_MS) {
        sendResponse({
          ok: true,
          data: existing.data,
          topDrivers: getTopShapDrivers(existing.data, 3),
          settings,
        });
        return;
      }
      if (!isScannableUrl(url)) {
        sendResponse({ ok: true, skipped: true, settings });
        return;
      }
      if (!settings.autoScanEnabled) {
        sendResponse({ ok: true, paused: true, settings });
        return;
      }
      const res = await scanTab(tabId, url, false);
      sendResponse({
        ...res,
        topDrivers: res.data ? getTopShapDrivers(res.data, 3) : [],
        settings,
      });
      return;
    }

    if (msg.type === "FORCE_RESCAN") {
      const { tabId, url } = msg;
      const res = await scanTab(tabId, url, true);
      sendResponse({
        ...res,
        topDrivers: res.data ? getTopShapDrivers(res.data, 3) : [],
        settings,
      });
      return;
    }

    if (msg.type === "SETTINGS_UPDATED") {
      const { tabId } = msg;
      if (tabId && tabVerdicts.has(tabId)) {
        const entry = tabVerdicts.get(tabId);
        await notifyContentBanner(tabId, entry.data, settings.lang);
      }
      sendResponse({ ok: true, settings });
    }
  })();

  return true; // keep async message channel open
});
