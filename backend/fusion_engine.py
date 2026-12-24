"""
Multi-Model Probability Fusion Engine for PhishGuard XAI (Bilingual EN / বাংলা).

Supports 3 fusion modes:
1. Consensus-Aware Fusion (Default):
   - Base accuracy weights: [0.9029, 0.9573, 0.9966]
   - Deep-URL awareness: reduces PhiUSIIL relative weight to 0.40 when the URL has
     a deep path (len > 10) or query parameters ('?', '=', '&') AND valid HTTPS/TLS
     and Mendeley + UCI Hybrid do not corroborate a phishing alert.
   - Outlier damping: if 2/3 models confidently predict Legitimate (both < 25%)
     while 1 outlier model outputs > 70%, computes 0.65 * median + 0.35 * weighted_mean.
   - Emits a concise bilingual disagreement_note ONLY when max(probs) - min(probs) > 0.50.
2. Accuracy-Weighted Soft-Voting: strict [0.9029, 0.9573, 0.9966].
3. Equal-Weight Average: simple mean of P1, P2, P3.

Risk thresholds:
  0.0% - 44.9%  -> Safe (নিরাপদ)
  45.0% - 69.9% -> Suspicious (সন্দেহজনক)
  70.0% - 100%  -> High Risk Phishing (উচ্চ ঝুঁকিপূর্ণ ফিশিং)
"""

from __future__ import annotations

from typing import Any, Dict, Optional
from urllib.parse import urlparse

import numpy as np

BASE_ACCURACY_WEIGHTS = {
    "mendeley": 0.9029,
    "uci": 0.9573,
    "phiusiil": 0.9966,
}

DEEP_HTTPS_PHI_WEIGHT = 0.40

RISK_LABELS_BN = {
    "Safe": "নিরাপদ",
    "Suspicious": "সন্দেহজনক",
    "High Risk Phishing": "উচ্চ ঝুঁকিপূর্ণ ফিশিং",
}


def classify_risk(fused_prob: float) -> tuple[str, str]:
    """Map fused phishing probability to calibrated risk level and verdict."""
    if fused_prob >= 0.70:
        return "High Risk Phishing", "Phishing"
    if fused_prob >= 0.45:
        return "Suspicious", "Suspicious"
    return "Safe", "Legitimate"


def _build_disagreement_note(
    probs: Dict[str, float],
    has_deep_or_query: bool,
    deep_https_adjusted: bool,
    outlier_damped: bool,
) -> Optional[Dict[str, Any]]:
    """Return a calm bilingual disagreement note ONLY when max(probs) - min(probs) > 0.50."""
    vals = list(probs.values())
    spread = max(vals) - min(vals)
    if spread <= 0.50:
        return None

    low_models = [k for k, p in probs.items() if p < 0.45]
    high_models = [k for k, p in probs.items() if p >= 0.55]

    if len(low_models) == 2 and len(high_models) == 1:
        outlier = high_models[0]
        if outlier == "phiusiil":
            if has_deep_or_query:
                msg = (
                    "PhiUSIIL was predominantly trained on root/homepage legitimate URLs without "
                    "deep paths or query strings; consensus from Mendeley & UCI Hybrid indicates "
                    "this URL is safe."
                )
                msg_bn = (
                    "PhiUSIIL মডেলটি মূলত হোমপেজ বা রুট URL-এর ওপর প্রশিক্ষিত; Mendeley ও UCI Hybrid "
                    "উভয় মডেলের ঐকমত্য অনুযায়ী এই ডিপ URL-টি নিরাপদ।"
                )
            else:
                msg = (
                    "PhiUSIIL was predominantly trained on 'www.' root/homepage legitimate URLs; "
                    "consensus from Mendeley & UCI Hybrid indicates this URL is safe."
                )
                msg_bn = (
                    "PhiUSIIL মডেলটি মূলত 'www.' যুক্ত হোমপেজ URL-এ প্রশিক্ষিত; Mendeley ও UCI Hybrid "
                    "উভয় মডেলের ঐকমত্য অনুযায়ী এই URL-টি নিরাপদ।"
                )
            title = "Consensus Resolution · Dataset Distribution Shift"
            title_bn = "ঐকমত্য বিশ্লেষণ · ডেটাসেট ডিস্ট্রিবিউশন পার্থক্য"
        elif outlier == "mendeley":
            title = "Consensus Resolution · Lexical Outlier"
            title_bn = "ঐকমত্য বিশ্লেষণ · লেক্সিক্যাল ব্যতিক্রম"
            msg = (
                "Mendeley Lexical RF flagged elevated string entropy or length patterns, "
                "while UCI Hybrid and PhiUSIIL agree this URL is legitimate."
            )
            msg_bn = (
                "Mendeley মডেল URL-এর দৈর্ঘ্য বা এন্ট্রপির কারণে সতর্কতা দিয়েছে, তবে UCI Hybrid ও "
                "PhiUSIIL উভয়ের মতে এটি বৈধ ওয়েবসাইট।"
            )
        else:
            title = "Consensus Resolution · Network/DOM Fallback"
            title_bn = "ঐকমত্য বিশ্লেষণ · নেটওয়ার্ক/DOM ফলব্যাক"
            msg = (
                "UCI Hybrid HGB scored higher due to structural rules or unavailable live telemetry, "
                "while Mendeley Lexical and PhiUSIIL agree this URL is legitimate."
            )
            msg_bn = (
                "লাইভ নেটওয়ার্ক বা DOM তথ্যের অভাবে UCI Hybrid ঝুঁকি বেশি দেখিয়েছে, তবে Mendeley ও "
                "PhiUSIIL উভয় মডেল একে নিরাপদ বলছে।"
            )
        return {
            "severity": "info",
            "title": title,
            "title_bn": title_bn,
            "message": msg,
            "message_bn": msg_bn,
            "outlier_model": outlier,
            "outlier_direction": "phishing",
            "spread": round(spread, 4),
            "deep_https_adjusted": deep_https_adjusted,
            "outlier_damped": outlier_damped,
        }

    if len(high_models) == 2 and len(low_models) == 1:
        outlier = low_models[0]
        if outlier == "uci":
            msg = (
                "UCI Hybrid HGB scored lower (often due to neutral fallbacks when live telemetry is "
                "offline or bot-protected), while Mendeley and PhiUSIIL both flag phishing indicators."
            )
            msg_bn = (
                "লাইভ টেলিমেট্রি না থাকায় UCI Hybrid কম ঝুঁকি দেখিয়েছে, তবে Mendeley ও PhiUSIIL "
                "উভয় মডেলই স্পষ্ট ফিশিং লক্ষণ শনাক্ত করেছে।"
            )
        else:
            msg = (
                "One model scored this URL as legitimate while two models strongly flag phishing "
                "risk; inspect the SHAP attribution panel below."
            )
            msg_bn = (
                "একটি মডেল একে নিরাপদ বললেও বাকি দুটি মডেল ফিশিং ঝুঁকি শনাক্ত করেছে; নিচের SHAP "
                "ব্যাখ্যা দেখে সিদ্ধান্ত নিন।"
            )
        return {
            "severity": "warning",
            "title": "Model Disagreement · 2/3 Flagged Phishing",
            "title_bn": "মডেল মতপার্থক্য · ৩টির মধ্যে ২টি ফিশিং শনাক্ত করেছে",
            "message": msg,
            "message_bn": msg_bn,
            "outlier_model": outlier,
            "outlier_direction": "legitimate",
            "spread": round(spread, 4),
            "deep_https_adjusted": deep_https_adjusted,
            "outlier_damped": outlier_damped,
        }

    return {
        "severity": "info",
        "title": "Model Divergence Detected",
        "title_bn": "মডেল স্কোরে পার্থক্য দেখা গেছে",
        "message": (
            f"Individual model probabilities diverged by {spread * 100:.0f} percentage points; "
            "review per-model SHAP drivers below for details."
        ),
        "message_bn": (
            f"মডেলগুলোর সম্ভাবনার মধ্যে {spread * 100:.0f}% পার্থক্য রয়েছে; বিস্তারিত বুঝতে নিচের "
            "SHAP ব্যাখ্যা দেখুন।"
        ),
        "outlier_model": None,
        "outlier_direction": None,
        "spread": round(spread, 4),
        "deep_https_adjusted": deep_https_adjusted,
        "outlier_damped": outlier_damped,
    }


def fuse_predictions(
    url: str,
    probs: Dict[str, float],
    live_diagnostics: Dict[str, Any],
    fusion_mode: str = "consensus",
) -> Dict[str, Any]:
    """Combine probabilities from Mendeley, UCI Hybrid, and PhiUSIIL models."""
    order = ("mendeley", "uci", "phiusiil")
    p_vec = np.array([float(probs[k]) for k in order], dtype=float)
    base_w = np.array([BASE_ACCURACY_WEIGHTS[k] for k in order], dtype=float)

    parsed = urlparse(url)
    path = parsed.path or ""
    has_deep_path = len(path) > 10
    has_query = bool(parsed.query) or any(ch in url for ch in ("?", "=", "&"))
    has_deep_or_query = has_deep_path or has_query

    is_https = parsed.scheme.lower() == "https"
    if live_diagnostics.get("live_fetch_enabled"):
        has_valid_https = is_https and (live_diagnostics.get("ssl_verified") is True)
    else:
        has_valid_https = is_https

    mode = fusion_mode if fusion_mode in ("consensus", "weighted", "average") else "consensus"
    deep_https_adjusted = False
    outlier_damped = False

    if mode == "consensus":
        mendeley_uci_safe = (probs["mendeley"] < 0.50) and (probs["uci"] < 0.50)
        if has_deep_or_query and has_valid_https and mendeley_uci_safe:
            raw_w = np.array(
                [
                    BASE_ACCURACY_WEIGHTS["mendeley"],
                    BASE_ACCURACY_WEIGHTS["uci"],
                    DEEP_HTTPS_PHI_WEIGHT,
                ],
                dtype=float,
            )
            deep_https_adjusted = True
        else:
            raw_w = base_w.copy()

        norm_w = raw_w / raw_w.sum()
        weighted_mean = float(np.dot(norm_w, p_vec))

        confident_legit = sum(1 for p in p_vec if p < 0.25)
        strong_phish_outlier = sum(1 for p in p_vec if p > 0.70)
        if confident_legit == 2 and strong_phish_outlier == 1:
            median_p = float(np.median(p_vec))
            fused_prob = 0.65 * median_p + 0.35 * weighted_mean
            outlier_damped = True
        else:
            fused_prob = weighted_mean

    elif mode == "weighted":
        norm_w = base_w / base_w.sum()
        fused_prob = float(np.dot(norm_w, p_vec))
    else:
        norm_w = np.array([1.0 / 3.0, 1.0 / 3.0, 1.0 / 3.0], dtype=float)
        fused_prob = float(np.mean(p_vec))

    risk_level, verdict = classify_risk(fused_prob)
    flagged_count = int(sum(1 for p in p_vec if p >= 0.50))
    safe_count = 3 - flagged_count

    if flagged_count == 0:
        consensus_label = "3/3 Models Safe"
        consensus_label_bn = "৩/৩ মডেল নিরাপদ বলেছে"
    elif flagged_count == 3:
        consensus_label = "3/3 Models Flagged"
        consensus_label_bn = "৩/৩ মডেল ফিশিং শনাক্ত করেছে"
    elif verdict == "Legitimate":
        consensus_label = f"{safe_count}/3 Models Safe"
        consensus_label_bn = f"{safe_count}/3 মডেল নিরাপদ বলেছে"
    else:
        consensus_label = f"{flagged_count}/3 Models Flagged"
        consensus_label_bn = f"{flagged_count}/3 মডেল ফিশিং শনাক্ত করেছে"

    disagreement_note = _build_disagreement_note(
        probs=probs,
        has_deep_or_query=has_deep_or_query,
        deep_https_adjusted=deep_https_adjusted,
        outlier_damped=outlier_damped,
    )

    if risk_level == "Safe":
        if disagreement_note:
            verdict_summary = (
                "This URL appears legitimate based on multi-model consensus, despite an isolated single-model warning."
            )
            verdict_summary_bn = (
                "একটি মডেলের বিচ্ছিন্ন সতর্কতা সত্ত্বেও সংখ্যাগরিষ্ঠ মডেলের ঐকমত্যে এই URL-টি নিরাপদ মনে হচ্ছে।"
            )
        else:
            verdict_summary = (
                "No phishing indicators detected across lexical, structural, and encryption checks."
            )
            verdict_summary_bn = (
                "URL-এর গঠন, এনক্রিপশন ও নিরাপত্তা যাচাইয়ে কোনো ফিশিং লক্ষণ পাওয়া যায়নি।"
            )
    elif risk_level == "Suspicious":
        verdict_summary = (
            "Mixed risk signals detected across the ensemble; inspect the SHAP attribution panel before trusting this link."
        )
        verdict_summary_bn = (
            "মডেলগুলোতে মিশ্র ঝুঁকির সংকেত পাওয়া গেছে; এই লিংকে তথ্য দেওয়ার আগে নিচের SHAP ব্যাখ্যা যাচাই করুন।"
        )
    else:
        verdict_summary = (
            "Strong phishing indicators detected across URL structure and security checks; avoid submitting credentials."
        )
        verdict_summary_bn = (
            "URL-এর গঠন ও নিরাপত্তা যাচাইয়ে স্পষ্ট ফিশিং ঝুঁকি পাওয়া গেছে; এখানে পাসওয়ার্ড বা ব্যক্তিগত তথ্য দেবেন না।"
        )

    return {
        "fusion_mode": mode,
        "fusion_weights": {
            "mendeley": round(float(norm_w[0]), 4),
            "uci": round(float(norm_w[1]), 4),
            "phiusiil": round(float(norm_w[2]), 4),
        },
        "fusion_adjustments": {
            "deep_https_adjusted": deep_https_adjusted,
            "outlier_damped": outlier_damped,
            "has_deep_path": has_deep_path,
            "has_query": has_query,
            "has_valid_https": has_valid_https,
        },
        "fused_probability": round(float(fused_prob), 6),
        "verdict": verdict,
        "risk_level": risk_level,
        "risk_level_bn": RISK_LABELS_BN[risk_level],
        "verdict_summary": verdict_summary,
        "verdict_summary_bn": verdict_summary_bn,
        "consensus_count": flagged_count,
        "consensus_total": 3,
        "consensus_label": consensus_label,
        "consensus_label_bn": consensus_label_bn,
        "disagreement_note": disagreement_note,
    }
