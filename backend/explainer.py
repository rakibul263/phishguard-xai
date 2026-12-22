"""
Model registry and human-readable real-time TreeSHAP explainability engine.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
import shap

from backend.feature_extractors import (
    align_features_to_model,
    extract_mendeley_features,
    extract_phiusiil_features,
    extract_uci_features,
)
from backend.fusion_engine import fuse_predictions

MODEL_SPECS: Dict[str, Dict[str, Any]] = {
    "mendeley": {
        "key": "mendeley",
        "filename": "dataset1_mendeley_RandomForest_model.joblib",
        "name": "Mendeley Lexical",
        "full_name": "Mendeley Lexical RF",
        "dataset": "Mendeley Phishing Detection Dataset",
        "algorithm": "Random Forest",
        "samples": 129_778,
        "feature_count": 41,
        "short_subtitle": "41 lexical features · Offline-safe",
        "test_accuracy": 0.9029,
        "test_f1": 0.8979,
        "weight": 0.9029,
        "shap_unit": "probability",
    },
    "uci": {
        "key": "uci",
        "filename": "dataset2_uci_phishing_websites_HistGradientBoosting_model.joblib",
        "name": "UCI Hybrid",
        "full_name": "UCI Websites Hybrid HGB",
        "dataset": "UCI Phishing Websites Dataset",
        "algorithm": "HistGradientBoosting",
        "samples": 5_849,
        "feature_count": 30,
        "short_subtitle": "30 URL, TLS, DNS & DOM signals",
        "test_accuracy": 0.9573,
        "test_f1": 0.9581,
        "weight": 0.9573,
        "shap_unit": "log-odds",
    },
    "phiusiil": {
        "key": "phiusiil",
        "filename": "dataset3_phiusiil_optimized_URLOnly_HGB_model.joblib",
        "name": "PhiUSIIL URL-Only",
        "full_name": "PhiUSIIL URL-Only HGB",
        "dataset": "UCI PhiUSIIL Phishing URL Dataset",
        "algorithm": "Regularized HistGradientBoosting",
        "samples": 234_987,
        "feature_count": 18,
        "short_subtitle": "18 leakage-free URL features",
        "test_accuracy": 0.9966,
        "test_f1": 0.9960,
        "weight": 0.9966,
        "shap_unit": "log-odds",
    },
}

# Clean human-readable labels mapped from cryptic internal column names
FEATURE_LABELS: Dict[str, str] = {
    # Mendeley
    "url_length": "Total URL Length",
    "number_of_dots_in_url": "Dots in URL",
    "having_repeated_digits_in_url": "Repeated Digits in URL",
    "number_of_digits_in_url": "Digits in URL",
    "number_of_special_char_in_url": "Special Symbols in URL",
    "number_of_hyphens_in_url": "Hyphens in URL",
    "number_of_underline_in_url": "Underscores in URL",
    "number_of_slash_in_url": "Path Slashes in URL",
    "number_of_questionmark_in_url": "Query Markers ('?')",
    "number_of_equal_in_url": "Equals Signs ('=')",
    "number_of_at_in_url": "Embedded '@' Symbols",
    "number_of_dollar_in_url": "Dollar Signs ('$')" ,
    "number_of_exclamation_in_url": "Exclamation Marks ('!')",
    "number_of_hashtag_in_url": "Anchor Hashes ('#')",
    "number_of_percent_in_url": "Percent Encodings ('%')",
    "domain_length": "Domain Name Length",
    "number_of_dots_in_domain": "Dots in Domain",
    "number_of_hyphens_in_domain": "Hyphens in Domain",
    "having_special_characters_in_domain": "Special Symbols in Domain",
    "number_of_special_characters_in_domain": "Domain Symbol Count",
    "having_digits_in_domain": "Digits in Domain",
    "number_of_digits_in_domain": "Domain Digit Count",
    "having_repeated_digits_in_domain": "Repeated Domain Digits",
    "number_of_subdomains": "Subdomain Depth",
    "having_dot_in_subdomain": "Dot in Subdomain",
    "having_hyphen_in_subdomain": "Hyphen in Subdomain",
    "average_subdomain_length": "Avg. Subdomain Length",
    "average_number_of_dots_in_subdomain": "Avg. Subdomain Dots",
    "average_number_of_hyphens_in_subdomain": "Avg. Subdomain Hyphens",
    "having_special_characters_in_subdomain": "Subdomain Special Chars",
    "number_of_special_characters_in_subdomain": "Subdomain Symbol Count",
    "having_digits_in_subdomain": "Digits in Subdomain",
    "number_of_digits_in_subdomain": "Subdomain Digit Count",
    "having_repeated_digits_in_subdomain": "Repeated Subdomain Digits",
    "having_path": "Has URL Path",
    "path_length": "Path Segment Depth",
    "having_query": "Has Query Parameters",
    "having_fragment": "Has URL Fragment",
    "having_anchor": "Has Anchor ('#')",
    "entropy_of_url": "URL Randomness (Entropy)",
    "entropy_of_domain": "Domain Randomness (Entropy)",
    # UCI Phishing Websites
    "having_ip_address": "Raw IP Hostname Check",
    "shortining_service": "URL Shortener Check",
    "having_at_symbol": "Embedded '@' Redirect",
    "double_slash_redirecting": "Double-Slash Redirect",
    "prefix_suffix": "Domain Hyphen Structure",
    "having_sub_domain": "Subdomain Nesting Level",
    "sslfinal_state": "SSL/HTTPS Certificate Trust",
    "domain_registration_length": "Domain Registration Span",
    "favicon": "Favicon Origin Match",
    "port": "Standard Web Port Check",
    "https_token": "Spoofed 'https' in Domain",
    "request_url": "External Asset Ratio",
    "url_of_anchor": "Page Anchor Link Safety",
    "links_in_tags": "Script & Meta Link Safety",
    "sfh": "Form Handler Safety (SFH)",
    "submitting_to_email": "Email Form Submission",
    "abnormal_url": "Hostname Structure Check",
    "redirect": "HTTP Redirect Chain",
    "on_mouseover": "Status Bar Spoofing (JS)",
    "rightclick": "Right-Click Blocking (JS)",
    "popupwindow": "Credential Pop-up Script",
    "iframe": "Hidden Iframe Check",
    "age_of_domain": "Domain Age Telemetry",
    "dnsrecord": "Live DNS Record Check",
    "web_traffic": "Web Traffic (Neutral Default)",
    "page_rank": "PageRank (Neutral Default)",
    "google_index": "Search Index (Neutral Default)",
    "links_pointing_to_page": "Internal Link Density",
    "statistical_report": "High-Risk TLD Screening",
    # PhiUSIIL
    "URLLength": "Total URL Length",
    "DomainLength": "Domain Name Length",
    "IsDomainIP": "Raw IP as Domain",
    "TLDLength": "Top-Level Domain Length",
    "NoOfSubDomain": "Subdomain Count",
    "HasObfuscation": "Percent-Encoding Obfuscation",
    "NoOfObfuscatedChar": "Obfuscated Char Count",
    "ObfuscationRatio": "Obfuscation Ratio",
    "NoOfLettersInURL": "Alphabetic Letter Count",
    "LetterRatioInURL": "Letter Proportion in URL",
    "NoOfDegitsInURL": "Numeric Digit Count",
    "DegitRatioInURL": "Digit Proportion in URL",
    "NoOfEqualsInURL": "Query Equals ('=') Count",
    "NoOfQMarkInURL": "Query Markers ('?')",
    "NoOfAmpersandInURL": "Query Ampersands ('&')",
    "NoOfOtherSpecialCharsInURL": "Extra URL Symbols",
    "SpacialCharRatioInURL": "Special Symbol Ratio",
    "IsHTTPS": "HTTPS Encryption",
}


def _human_readable_reason(
    model_key: str, feature: str, value: float, shap_val: float
) -> str:
    """Return a concise, scannable 1-line plain-English explanation."""
    pushes_phish = shap_val > 0
    effect = "raised phishing risk" if pushes_phish else "supported legitimacy"
    label = FEATURE_LABELS.get(feature, feature)

    if model_key == "uci":
        if feature == "sslfinal_state":
            if value == 1:
                return f"Valid HTTPS/TLS trust (+1) strongly {effect}."
            if value == 0:
                return f"Unverified HTTPS certificate state (0) {effect}."
            return f"Unencrypted HTTP or invalid TLS (-1) {effect}."
        if feature == "prefix_suffix":
            return (
                f"No deceptive hyphen in the domain (+1) {effect}."
                if value == 1
                else f"Domain contains a prefix-suffix hyphen (-1), which {effect}."
            )
        if feature == "url_of_anchor":
            state_txt = {1: "Same-domain page anchors (+1)", 0: "Neutral/unavailable anchor telemetry (0)", -1: "Suspicious external/dead anchors (-1)"}.get(int(value), f"Anchor score ({value:g})")
            return f"{state_txt} {effect}."
        if feature == "dnsrecord":
            return (
                f"Live DNS record resolved cleanly (+1), which {effect}."
                if value == 1
                else f"DNS lookup failed or was skipped ({int(value)}), which {effect}."
            )
        if feature == "redirect":
            return (
                f"Multiple HTTP redirects detected, which {effect}."
                if value >= 0.5
                else f"Normal redirect count (0–1), which {effect}."
            )
        if value == 0 and feature in ("web_traffic", "page_rank", "google_index", "age_of_domain", "domain_registration_length"):
            return f"{label} defaulted to neutral (0), which {effect}."
        state_lbl = {1: "safe (+1)", 0: "neutral (0)", -1: "risky (-1)"}.get(int(value), f"{value:g}")
        return f"{label} evaluated as {state_lbl}, which {effect}."

    if model_key == "phiusiil":
        if feature == "IsHTTPS":
            return f"Active HTTPS encryption (1) {effect}." if value >= 0.5 else f"Missing HTTPS encryption (0) strongly {effect}."
        if feature == "NoOfOtherSpecialCharsInURL":
            return f"URL has {int(value)} non-alphanumeric symbols, which {effect}."
        if feature == "SpacialCharRatioInURL":
            return f"Special symbols represent {value * 100:.1f}% of the URL, which {effect}."
        if feature == "LetterRatioInURL":
            return f"Alphabetic letters represent {value * 100:.1f}% of the URL, which {effect}."
        if feature == "NoOfSubDomain":
            return f"Domain uses {int(value)} subdomain level(s), which {effect}."
        if feature in ("URLLength", "DomainLength", "TLDLength"):
            return f"{label} of {int(value)} characters {effect}."
        if feature == "NoOfDegitsInURL":
            return f"URL contains {int(value)} numeric digit(s), which {effect}."
        return f"{label} ({value:g}) {effect}."

    # Mendeley
    if feature in ("entropy_of_url", "entropy_of_domain"):
        tone = "elevated randomness" if value >= 4.1 else "low/structured randomness"
        return f"{label} is {value:.2f} bits ({tone}), which {effect}."
    if feature in ("url_length", "domain_length"):
        return f"{label} of {int(value)} characters {effect}."
    if feature == "average_subdomain_length":
        return f"Average host label length of {value:.1f} characters {effect}."
    if feature == "path_length":
        return f"Path depth of {int(value)} segment(s) {effect}."
    if feature.startswith("having_"):
        state = "present" if value >= 0.5 else "absent"
        return f"{label} is {state}, which {effect}."
    return f"{label} ({value:g}) {effect}."


class PhishGuardEngine:
    """Holds all 3 pre-trained models and their startup-cached SHAP TreeExplainers."""

    def __init__(self, project_root: Path) -> None:
        self.project_root = project_root
        self.models: Dict[str, Any] = {}
        self.explainers: Dict[str, shap.TreeExplainer] = {}
        self.feature_names: Dict[str, List[str]] = {}
        self.startup_ms: float = 0.0
        self.loaded: bool = False

    def _resolve_model_path(self, filename: str) -> Path:
        primary = self.project_root / "models" / filename
        if primary.exists():
            return primary
        fallback = self.project_root / filename
        if fallback.exists():
            return fallback
        raise FileNotFoundError(
            f"Pre-trained model '{filename}' not found in '{primary.parent}' or '{self.project_root}'."
        )

    def load(self) -> None:
        """Load all 3 .joblib models and initialize shap.TreeExplainer once at startup."""
        t0 = time.perf_counter()
        for key, spec in MODEL_SPECS.items():
            path = self._resolve_model_path(spec["filename"])
            model = joblib.load(path)
            self.models[key] = model
            self.feature_names[key] = list(model.feature_names_in_)
            self.explainers[key] = shap.TreeExplainer(model)
        self.startup_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        self.loaded = True

    def _extract_class1_shap(
        self, key: str, df: pd.DataFrame
    ) -> Tuple[np.ndarray, float]:
        """Compute local TreeSHAP values for class 1 (Phishing) safely across SHAP versions."""
        explainer = self.explainers[key]
        raw_sv = explainer.shap_values(df)

        if isinstance(raw_sv, list):
            sv_vec = np.asarray(raw_sv[1])[0]
        else:
            arr = np.asarray(raw_sv)
            if arr.ndim == 3:
                sv_vec = arr[0, :, 1]
            elif arr.ndim == 2:
                sv_vec = arr[0]
            else:
                sv_vec = arr.reshape(-1)

        ev = explainer.expected_value
        if isinstance(ev, (list, tuple, np.ndarray)):
            ev_arr = np.asarray(ev).reshape(-1)
            base_val = float(ev_arr[1] if len(ev_arr) > 1 else ev_arr[0])
        else:
            base_val = float(ev)

        return sv_vec.astype(float), base_val

    def _build_shap_payload(
        self, key: str, df: pd.DataFrame, top_k: int = 6
    ) -> Dict[str, Any]:
        sv_vec, base_val = self._extract_class1_shap(key, df)
        cols = list(df.columns)
        vals = df.iloc[0].to_dict()

        contributions = []
        for idx, col in enumerate(cols):
            sv = float(sv_vec[idx])
            fval = float(vals[col])
            contributions.append(
                {
                    "feature": col,
                    "display_name": FEATURE_LABELS.get(col, col),
                    "value": round(fval, 4) if not float(fval).is_integer() else int(fval),
                    "shap_value": round(sv, 6),
                    "abs_shap": abs(sv),
                    "direction": "phishing" if sv >= 0 else "legitimate",
                    "explanation": _human_readable_reason(key, col, fval, sv),
                }
            )

        contributions.sort(key=lambda item: item["abs_shap"], reverse=True)
        top_items = []
        for item in contributions[:top_k]:
            clean = dict(item)
            clean.pop("abs_shap", None)
            top_items.append(clean)

        summary_bullets = [
            item["explanation"] for item in top_items[:5] if abs(item["shap_value"]) > 1e-5
        ]

        return {
            "base_value": round(base_val, 6),
            "shap_unit": MODEL_SPECS[key]["shap_unit"],
            "top_contributors": top_items,
            "summary_bullets": summary_bullets,
        }

    def predict_single(
        self,
        url: str,
        fusion_mode: str = "consensus",
        live_fetch: bool = True,
        include_shap: bool = True,
    ) -> Dict[str, Any]:
        """Run all 3 extractors, models, fusion engine, and optional local SHAP analysis."""
        if not self.loaded:
            raise RuntimeError("Models have not been loaded yet.")

        t_start = time.perf_counter()

        f_mendeley = extract_mendeley_features(url)
        f_uci, live_diag = extract_uci_features(url, live_fetch=live_fetch)
        f_phiusiil = extract_phiusiil_features(url)

        dfs = {
            "mendeley": align_features_to_model(f_mendeley, self.models["mendeley"]),
            "uci": align_features_to_model(f_uci, self.models["uci"]),
            "phiusiil": align_features_to_model(f_phiusiil, self.models["phiusiil"]),
        }
        raw_features = {"mendeley": f_mendeley, "uci": f_uci, "phiusiil": f_phiusiil}

        model_results: Dict[str, Dict[str, Any]] = {}
        probs_map: Dict[str, float] = {}

        for key in ("mendeley", "uci", "phiusiil"):
            t_m = time.perf_counter()
            model = self.models[key]
            df = dfs[key]
            proba_arr = model.predict_proba(df)[0]
            classes = list(model.classes_)
            idx_phish = classes.index(1) if 1 in classes else 1
            p_phish = float(proba_arr[idx_phish])
            pred_label = "Phishing" if p_phish >= 0.50 else "Legitimate"

            shap_payload = self._build_shap_payload(key, df, top_k=6) if include_shap else None
            m_latency = round((time.perf_counter() - t_m) * 1000.0, 2)

            spec = MODEL_SPECS[key]
            formatted_features = [
                {
                    "feature": col,
                    "display_name": FEATURE_LABELS.get(col, col),
                    "value": (
                        int(raw_features[key][col])
                        if float(raw_features[key][col]).is_integer()
                        else round(float(raw_features[key][col]), 4)
                    ),
                }
                for col in self.feature_names[key]
            ]

            model_results[key] = {
                "key": key,
                "name": spec["name"],
                "full_name": spec["full_name"],
                "dataset": spec["dataset"],
                "algorithm": spec["algorithm"],
                "short_subtitle": self._build_short_subtitle(key, live_diag),
                "feature_scope": spec["short_subtitle"],
                "feature_count": len(self.feature_names[key]),
                "test_accuracy": spec["test_accuracy"],
                "test_f1": spec["test_f1"],
                "weight": spec["weight"],
                "phishing_probability": round(p_phish, 6),
                "legitimate_probability": round(1.0 - p_phish, 6),
                "prediction": pred_label,
                "is_phishing": p_phish >= 0.50,
                "status_note": self._build_status_note(key, live_diag, raw_features[key]),
                "latency_ms": m_latency,
                "shap": shap_payload,
                "extracted_features": formatted_features,
            }
            probs_map[key] = p_phish

        fusion = fuse_predictions(
            url=url,
            probs=probs_map,
            live_diagnostics=live_diag,
            fusion_mode=fusion_mode,
        )

        total_latency_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

        return {
            "url": url,
            **fusion,
            "latency_ms": total_latency_ms,
            "live_diagnostics": live_diag,
            "models": model_results,
        }

    @staticmethod
    def _build_short_subtitle(key: str, live_diag: Dict[str, Any]) -> str:
        if key == "mendeley":
            return "41 lexical features · Instant"
        if key == "phiusiil":
            return "18 pure URL features · Instant"
        if not live_diag.get("live_fetch_enabled"):
            return "30 hybrid rules · Fast offline"
        if live_diag.get("html_fetched"):
            return "30 hybrid features · Live DOM"
        if live_diag.get("bot_protected"):
            return "30 hybrid features · TLS live"
        return "30 hybrid features · Fallback"

    @staticmethod
    def _build_status_note(
        key: str, live_diag: Dict[str, Any], feats: Dict[str, float]
    ) -> str:
        if key == "mendeley":
            return (
                f"Lexical scan ({int(feats['url_length'])} chars, "
                f"entropy {feats['entropy_of_url']:.2f} bits)"
            )
        if key == "phiusiil":
            https_str = "HTTPS" if feats.get("IsHTTPS", 0) >= 0.5 else "HTTP"
            return (
                f"Leakage-free URL scan ({https_str}, "
                f"{int(feats['NoOfOtherSpecialCharsInURL'])} symbols)"
            )
        if not live_diag.get("live_fetch_enabled"):
            return "Fast URL rules; live DNS/HTML disabled"
        if live_diag.get("html_fetched"):
            tls = "TLS verified" if live_diag.get("ssl_verified") else "unverified TLS"
            return f"Live HTTP {live_diag.get('http_status')} · {tls}"
        if live_diag.get("bot_protected"):
            tls = "TLS verified" if live_diag.get("ssl_verified") else "unverified TLS"
            return f"Bot-protected (HTTP {live_diag.get('http_status')}) · {tls}"
        return live_diag.get("fetch_error") or "URL rules applied; neutral fallback"
