"""
Multi-Model Probability Fusion Engine for PhishGuard XAI.

Supports 3 fusion modes:
1. Consensus-Aware Fusion (Default):
   - Base accuracy weights: [0.9029, 0.9573, 0.9966]
   - Deep-URL awareness: reduces PhiUSIIL relative weight to 0.40 when the URL has
     a deep path (len > 10) or query parameters ('?', '=', '&') AND valid HTTPS/TLS
     and Mendeley + UCI Hybrid do not corroborate a phishing alert.
   - Outlier damping: if 2/3 models confidently predict Legitimate (both < 25%)
     while 1 outlier model outputs > 70%, computes 0.65 * median + 0.35 * weighted_mean.
   - Emits a concise disagreement_note ONLY when max(probs) - min(probs) > 0.50.
2. Accuracy-Weighted Soft-Voting: strict [0.9029, 0.9573, 0.9966].
3. Equal-Weight Average: simple mean of P1, P2, P3.

Risk thresholds:
  0.0% - 44.9%  -> Safe
  45.0% - 69.9% -> Suspicious
  70.0% - 100%  -> High Risk Phishing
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
    """Return a calm disagreement note ONLY when max(probs) - min(probs) > 0.50."""
    vals = list(probs.values())
    spread = max(vals) - min(vals)
    if spread <= 0.50:
        return None

    low_models = [k for k, p in probs.items() if p < 0.45]
    high_models = [k for k, p in probs.items() if p >= 0.55]

    if len(low_models) == 2 and len(high_models) == 1:
        outlier = high_models[0]
        if outlier == "phiusiil":
            msg = (
                "PhiUSIIL was predominantly trained on root/homepage legitimate URLs without "
                "deep paths or query strings; consensus from Mendeley & UCI Hybrid indicates "
                "this URL is safe."
                if has_deep_or_query
                else "PhiUSIIL was predominantly trained on 'www.' root/homepage legitimate URLs; "
                "consensus from Mendeley & UCI Hybrid indicates this URL is safe."
            )
            title = "Consensus Resolution · Dataset Distribution Shift"
        elif outlier == "mendeley":
            title = "Consensus Resolution · Lexical Outlier"
            msg = (
                "Mendeley Lexical RF flagged elevated string entropy or length patterns, "
                "while UCI Hybrid and PhiUSIIL agree this URL is legitimate."
            )
        else:
            title = "Consensus Resolution · Network/DOM Fallback"
            msg = (
                "UCI Hybrid HGB scored higher due to structural rules or unavailable live telemetry, "
                "while Mendeley Lexical and PhiUSIIL agree this URL is legitimate."
            )
        return {
            "severity": "info",
            "title": title,
            "message": msg,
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
        else:
            msg = (
                "One model scored this URL as legitimate while two models strongly flag phishing "
                "risk; inspect the SHAP attribution panel below."
            )
        return {
            "severity": "warning",
            "title": "Model Disagreement · 2/3 Flagged Phishing",
            "message": msg,
            "outlier_model": outlier,
            "outlier_direction": "legitimate",
            "spread": round(spread, 4),
            "deep_https_adjusted": deep_https_adjusted,
            "outlier_damped": outlier_damped,
        }

    return {
        "severity": "info",
        "title": "Model Divergence Detected",
        "message": (
            f"Individual model probabilities diverged by {spread * 100:.0f} percentage points; "
            "review per-model SHAP drivers below for details."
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
        # Valid HTTPS if TLS verified, or DNS resolved without explicit SSL failure
        has_valid_https = is_https and (live_diagnostics.get("ssl_verified") is True)
    else:
        has_valid_https = is_https

    mode = fusion_mode if fusion_mode in ("consensus", "weighted", "average") else "consensus"
    deep_https_adjusted = False
    outlier_damped = False

    if mode == "consensus":
        # Only soften PhiUSIIL weight when Mendeley & UCI Hybrid do NOT corroborate phishing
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

        # Outlier damping: 2/3 confidently Legitimate (< 25%) while 1 outlier > 70%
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
    elif flagged_count == 3:
        consensus_label = "3/3 Models Flagged"
    elif verdict == "Legitimate":
        consensus_label = f"{safe_count}/3 Models Safe"
    else:
        consensus_label = f"{flagged_count}/3 Models Flagged"

    disagreement_note = _build_disagreement_note(
        probs=probs,
        has_deep_or_query=has_deep_or_query,
        deep_https_adjusted=deep_https_adjusted,
        outlier_damped=outlier_damped,
    )

    # Concise plain-English verdict sentence
    if risk_level == "Safe":
        if disagreement_note:
            verdict_summary = (
                "This URL appears legitimate based on multi-model consensus, despite an isolated single-model warning."
            )
        else:
            verdict_summary = (
                "No phishing indicators detected across lexical, structural, and encryption checks."
            )
    elif risk_level == "Suspicious":
        verdict_summary = (
            "Mixed risk signals detected across the ensemble; inspect the SHAP attribution panel before trusting this link."
        )
    else:
        verdict_summary = (
            "Strong phishing indicators detected across URL structure and security checks; avoid submitting credentials."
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
        "verdict_summary": verdict_summary,
        "consensus_count": flagged_count,
        "consensus_total": 3,
        "consensus_label": consensus_label,
        "disagreement_note": disagreement_note,
    }
