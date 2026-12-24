"""
Model registry and bilingual (EN / বাংলা) real-time TreeSHAP explainability engine.
Supports renamed 5-fold `.joblib` models cleanly with automatic fallback aliases.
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
        "filename": "dataset1_mendeley_RandomForest_5fold_model.joblib",
        "fallback_filenames": ["dataset1_mendeley_RandomForest_model.joblib"],
        "name": "Mendeley Lexical",
        "name_bn": "Mendeley লেক্সিক্যাল",
        "full_name": "Mendeley Lexical RF",
        "dataset": "Mendeley Phishing Detection Dataset",
        "algorithm": "Random Forest",
        "samples": 129_778,
        "feature_count": 41,
        "short_subtitle": "41 lexical features · Instant",
        "short_subtitle_bn": "৪১টি URL ফিচার · তাৎক্ষণিক",
        "test_accuracy": 0.9029,
        "test_f1": 0.8979,
        "weight": 0.9029,
        "shap_unit": "probability",
    },
    "uci": {
        "key": "uci",
        "filename": "dataset2_uci_phishing_websites_HistGradientBoosting_5fold_model.joblib",
        "fallback_filenames": ["dataset2_uci_phishing_websites_HistGradientBoosting_model.joblib"],
        "name": "UCI Hybrid",
        "name_bn": "UCI হাইব্রিড",
        "full_name": "UCI Websites Hybrid HGB",
        "dataset": "UCI Phishing Websites Dataset",
        "algorithm": "HistGradientBoosting",
        "samples": 5_849,
        "feature_count": 30,
        "short_subtitle": "30 URL, TLS, DNS & DOM signals",
        "short_subtitle_bn": "৩০টি URL, SSL ও পেজ সংকেত",
        "test_accuracy": 0.9573,
        "test_f1": 0.9581,
        "weight": 0.9573,
        "shap_unit": "log-odds",
    },
    "phiusiil": {
        "key": "phiusiil",
        "filename": "dataset3_phiusiil_live_aligned_URLOnly_HGB_5fold_model.joblib",
        "fallback_filenames": ["dataset3_phiusiil_optimized_URLOnly_HGB_model.joblib"],
        "name": "PhiUSIIL URL-Only",
        "name_bn": "PhiUSIIL URL-অনলি",
        "full_name": "PhiUSIIL URL-Only HGB",
        "dataset": "UCI PhiUSIIL Phishing URL Dataset",
        "algorithm": "Regularized HistGradientBoosting",
        "samples": 234_987,
        "feature_count": 18,
        "short_subtitle": "18 leakage-free URL features",
        "short_subtitle_bn": "১৮টি বিশুদ্ধ URL ফিচার",
        "test_accuracy": 0.9966,
        "test_f1": 0.9960,
        "weight": 0.9966,
        "shap_unit": "log-odds",
    },
}

# Clean human-readable labels (EN)
FEATURE_LABELS: Dict[str, str] = {
    # Mendeley (41)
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
    # UCI Phishing Websites (30)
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
    # PhiUSIIL (18)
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

# Natural Bengali human-readable labels (BN)
FEATURE_LABELS_BN: Dict[str, str] = {
    # Mendeley
    "url_length": "URL-এর মোট দৈর্ঘ্য",
    "number_of_dots_in_url": "URL-এ ডটের (.) সংখ্যা",
    "having_repeated_digits_in_url": "URL-এ পুনরাবৃত্ত সংখ্যা",
    "number_of_digits_in_url": "URL-এ সংখ্যার পরিমাণ",
    "number_of_special_char_in_url": "URL-এ বিশেষ চিহ্নের সংখ্যা",
    "number_of_hyphens_in_url": "URL-এ হাইফেনের (-) সংখ্যা",
    "number_of_underline_in_url": "URL-এ আন্ডারস্কোরের (_) সংখ্যা",
    "number_of_slash_in_url": "URL-এ স্ল্যাশের (/) সংখ্যা",
    "number_of_questionmark_in_url": "প্রশ্নবোধক চিহ্ন ('?')",
    "number_of_equal_in_url": "সমান চিহ্ন ('=')",
    "number_of_at_in_url": "URL-এ '@' চিহ্ন",
    "number_of_dollar_in_url": "ডলার চিহ্ন ('$')" ,
    "number_of_exclamation_in_url": "বিস্ময়সূচক চিহ্ন ('!')",
    "number_of_hashtag_in_url": "অ্যাঙ্কর হ্যাশ ('#')",
    "number_of_percent_in_url": "পার্সেন্ট এনকোডিং ('%')",
    "domain_length": "ডোমেইন নামের দৈর্ঘ্য",
    "number_of_dots_in_domain": "ডোমেইনে ডটের সংখ্যা",
    "number_of_hyphens_in_domain": "ডোমেইনে হাইফেনের সংখ্যা",
    "having_special_characters_in_domain": "ডোমেইনে বিশেষ চিহ্ন",
    "number_of_special_characters_in_domain": "ডোমেইনে বিশেষ চিহ্নের সংখ্যা",
    "having_digits_in_domain": "ডোমেইনে সংখ্যার উপস্থিতি",
    "number_of_digits_in_domain": "ডোমেইনে সংখ্যার পরিমাণ",
    "having_repeated_digits_in_domain": "ডোমেইনে পুনরাবৃত্ত সংখ্যা",
    "number_of_subdomains": "সাবডোমেইনের স্তর",
    "having_dot_in_subdomain": "সাবডোমেইনে ডট",
    "having_hyphen_in_subdomain": "সাবডোমেইনে হাইফেন",
    "average_subdomain_length": "সাবডোমেইনের গড় দৈর্ঘ্য",
    "average_number_of_dots_in_subdomain": "সাবডোমেইনে গড় ডট",
    "average_number_of_hyphens_in_subdomain": "সাবডোমেইনে গড় হাইফেন",
    "having_special_characters_in_subdomain": "সাবডোমেইনে বিশেষ চিহ্ন",
    "number_of_special_characters_in_subdomain": "সাবডোমেইনে বিশেষ চিহ্নের সংখ্যা",
    "having_digits_in_subdomain": "সাবডোমেইনে সংখ্যা",
    "number_of_digits_in_subdomain": "সাবডোমেইনে সংখ্যার পরিমাণ",
    "having_repeated_digits_in_subdomain": "সাবডোমেইনে পুনরাবৃত্ত সংখ্যা",
    "having_path": "URL পাথের উপস্থিতি",
    "path_length": "URL পাথের গভীরতা",
    "having_query": "কোয়েরি প্যারামিটার",
    "having_fragment": "URL ফ্র্যাগমেন্ট",
    "having_anchor": "অ্যাঙ্কর চিহ্ন ('#')",
    "entropy_of_url": "URL-এর এলোমেলো মাত্রা (এন্ট্রপি)",
    "entropy_of_domain": "ডোমেইনের এলোমেলো মাত্রা (এন্ট্রপি)",
    # UCI
    "having_ip_address": "সরাসরি IP ঠিকানা যাচাই",
    "shortining_service": "শর্টনার লিংক যাচাই",
    "having_at_symbol": "'@' রিডাইরেক্ট চিহ্ন",
    "double_slash_redirecting": "ডাবল-স্ল্যাশ রিডাইরেক্ট",
    "prefix_suffix": "ডোমেইনে হাইফেন গঠন",
    "having_sub_domain": "সাবডোমেইনের গভীরতা",
    "sslfinal_state": "SSL/HTTPS সার্টিফিকেট আস্থা",
    "domain_registration_length": "ডোমেইন রেজিস্ট্রেশন মেয়াদ",
    "favicon": "ফ্যাভিকন উৎস যাচাই",
    "port": "স্ট্যান্ডার্ড ওয়েব পোর্ট",
    "https_token": "ডোমেইনে ভুয়া 'https' শব্দ",
    "request_url": "বাহ্যিক ছবির/রিসোর্সের অনুপাত",
    "url_of_anchor": "পেজের লিংক নিরাপত্তা",
    "links_in_tags": "স্ক্রিপ্ট ও মেটা লিংক নিরাপত্তা",
    "sfh": "ফর্ম সাবমিশন নিরাপত্তা (SFH)",
    "submitting_to_email": "ইমেইলে ফর্ম ডেটা পাঠানো",
    "abnormal_url": "হোস্টনেমের গঠন যাচাই",
    "redirect": "HTTP রিডাইরেক্ট চেইন",
    "on_mouseover": "স্ট্যাটাস বার স্পুফিং (JS)",
    "rightclick": "রাইট-ক্লিক ব্লকিং (JS)",
    "popupwindow": "পপ-আপ পাসওয়ার্ড প্রম্পট",
    "iframe": "গোপন আইফ্রেম (Iframe)",
    "age_of_domain": "ডোমেইনের বয়স",
    "dnsrecord": "লাইভ DNS রেকর্ড যাচাই",
    "web_traffic": "ওয়েব ট্রাফিক (নিরপেক্ষ)",
    "page_rank": "পেজর‍্যাংক (নিরপেক্ষ)",
    "google_index": "সার্চ ইনডেক্স (নিরপেক্ষ)",
    "links_pointing_to_page": "অভ্যন্তরীণ লিংকের ঘনত্ব",
    "statistical_report": "ঝুঁকিপূর্ণ ডোমেইন এক্সটেনশন (TLD)",
    # PhiUSIIL
    "URLLength": "URL-এর মোট দৈর্ঘ্য",
    "DomainLength": "ডোমেইন নামের দৈর্ঘ্য",
    "IsDomainIP": "ডোমেইন হিসেবে সরাসরি IP",
    "TLDLength": "টপ-লেভেল ডোমেইনের দৈর্ঘ্য",
    "NoOfSubDomain": "সাবডোমেইনের সংখ্যা",
    "HasObfuscation": "URL অস্পষ্টকরণ (এনকোডিং)",
    "NoOfObfuscatedChar": "এনকোডেড অক্ষরের সংখ্যা",
    "ObfuscationRatio": "অস্পষ্টকরণের অনুপাত",
    "NoOfLettersInURL": "URL-এ বর্ণের সংখ্যা",
    "LetterRatioInURL": "URL-এ বর্ণের অনুপাত",
    "NoOfDegitsInURL": "URL-এ সংখ্যার পরিমাণ",
    "DegitRatioInURL": "URL-এ সংখ্যার অনুপাত",
    "NoOfEqualsInURL": "সমান চিহ্নের ('=') সংখ্যা",
    "NoOfQMarkInURL": "প্রশ্নবোধক চিহ্নের ('?') সংখ্যা",
    "NoOfAmpersandInURL": "অ্যাম্পারস্যান্ড ('&') সংখ্যা",
    "NoOfOtherSpecialCharsInURL": "অতিরিক্ত বিশেষ চিহ্ন",
    "SpacialCharRatioInURL": "বিশেষ চিহ্নের অনুপাত",
    "IsHTTPS": "HTTPS এনক্রিপশন",
}


def _human_readable_reasons(
    model_key: str, feature: str, value: float, shap_val: float
) -> Tuple[str, str]:
    """Return concise, natural (English, Bengali) plain-language explanations."""
    pushes_phish = shap_val > 0
    effect_en = "raised phishing risk" if pushes_phish else "supported legitimacy"
    effect_bn = "ফিশিং ঝুঁকি বাড়িয়েছে" if pushes_phish else "ওয়েবসাইটটি নিরাপদ হওয়ার পক্ষে কাজ করেছে"
    label_en = FEATURE_LABELS.get(feature, feature)
    label_bn = FEATURE_LABELS_BN.get(feature, label_en)

    if model_key == "uci":
        if feature == "sslfinal_state":
            if value == 1:
                return (
                    f"Valid HTTPS/TLS trust (+1) strongly {effect_en}.",
                    f"বিশ্বস্ত HTTPS/SSL নিরাপত্তা সার্টিফিকেট পাওয়া গেছে, যা {effect_bn}।",
                )
            if value == 0:
                return (
                    f"Unverified HTTPS certificate state (0) {effect_en}.",
                    f"HTTPS সার্টিফিকেট যাচাই করা যায়নি (নিরপেক্ষ অবস্থা), যা {effect_bn}।",
                )
            return (
                f"Unencrypted HTTP or invalid TLS (-1) {effect_en}.",
                f"বিশ্বস্ত SSL নিরাপত্তা সার্টিফিকেট পাওয়া যায়নি, যা {effect_bn}।",
            )
        if feature == "url_of_anchor":
            if value == -1:
                return (
                    f"Suspicious external/dead page anchors (-1) {effect_en}.",
                    f"পেজের লিংকগুলো সন্দেহজনক বাইরের ঠিকানায় নির্দেশ করছে, যা {effect_bn}।",
                )
            if value == 1:
                return (
                    f"Same-domain page anchors (+1) {effect_en}.",
                    f"পেজের লিংকগুলো একই মূল ডোমেইনে নির্দেশ করছে, যা {effect_bn}।",
                )
            return (
                f"Anchor link telemetry defaulted to neutral (0), which {effect_en}.",
                f"পেজের লিংক তথ্য নিরপেক্ষ (0) থাকায় তা {effect_bn}।",
            )
        if feature == "prefix_suffix":
            if value == -1:
                return (
                    f"Domain contains a prefix-suffix hyphen (-1), which {effect_en}.",
                    f"ডোমেইন নামে হাইফেন (-) ব্যবহার করা হয়েছে (প্রায়ই নকল ব্র্যান্ডে দেখা যায়), যা {effect_bn}।",
                )
            return (
                f"No deceptive hyphen in the domain (+1) {effect_en}.",
                f"ডোমেইন নামে কোনো সন্দেহজনক হাইফেন নেই, যা {effect_bn}।",
            )
        if feature == "having_ip_address":
            if value == -1:
                return (
                    f"Hostname uses a raw IP address instead of a domain (-1), which {effect_en}.",
                    f"ডোমেইন নামের বদলে সরাসরি IP ঠিকানা ব্যবহার করা হয়েছে, যা {effect_bn}।",
                )
            return (
                f"Standard domain name instead of raw IP (+1) {effect_en}.",
                f"সরাসরি IP-এর বদলে সাধারণ ডোমেইন নাম ব্যবহার করা হয়েছে, যা {effect_bn}।",
            )
        if feature == "shortining_service":
            if value == -1:
                return (
                    f"Uses a URL shortening service (-1) hiding the destination, which {effect_en}.",
                    f"আসল ঠিকানা লুকানোর জন্য URL শর্টনার সার্ভিস ব্যবহার করা হয়েছে, যা {effect_bn}।",
                )
            return (
                f"Not using a URL shortener (+1) {effect_en}.",
                f"কোনো URL শর্টনার ব্যবহার করা হয়নি, যা {effect_bn}।",
            )
        if feature == "dnsrecord":
            if value == 1:
                return (
                    f"Live DNS record resolved cleanly (+1), which {effect_en}.",
                    f"লাইভ DNS রেকর্ড সফলভাবে পাওয়া গেছে, যা {effect_bn}।",
                )
            return (
                f"DNS lookup failed or was skipped ({int(value)}), which {effect_en}.",
                f"DNS রেকর্ড পাওয়া যায়নি বা যাচাই বন্ধ ছিল, যা {effect_bn}।",
            )
        if feature == "sfh":
            if value == -1:
                return (
                    f"Empty or suspicious form handler (-1) {effect_en}.",
                    f"ওয়েবসাইটের ফর্ম সাবমিশন গন্তব্য সন্দেহজনক বা ফাঁকা, যা {effect_bn}।",
                )
            if value == 1:
                return (
                    f"Form submits safely to same domain (+1), which {effect_en}.",
                    f"ফর্ম ডেটা নিরাপদভাবে একই ডোমেইনে পাঠানো হয়, যা {effect_bn}।",
                )
            return (
                f"Form handler telemetry is neutral (0), which {effect_en}.",
                f"ফর্ম নিরাপত্তা তথ্য নিরপেক্ষ (0) থাকায় তা {effect_bn}।",
            )
        if feature == "redirect":
            if value >= 0.5:
                return (
                    f"Multiple HTTP redirects detected, which {effect_en}.",
                    f"একাধিকবার অন্য ঠিকানায় রিডাইরেক্ট করা হয়েছে, যা {effect_bn}।",
                )
            return (
                f"Normal redirect count (0–1), which {effect_en}.",
                f"স্বাভাবিক রিডাইরেক্ট আচরণ পাওয়া গেছে, যা {effect_bn}।",
            )
        if value == 0 and feature in ("web_traffic", "page_rank", "google_index", "age_of_domain", "domain_registration_length"):
            return (
                f"{label_en} defaulted to neutral (0), which {effect_en}.",
                f"{label_bn} নিরপেক্ষ মান (0) হিসেবে ধরা হয়েছে, যা {effect_bn}।",
            )
        state_en = {1: "safe (+1)", 0: "neutral (0)", -1: "risky (-1)"}.get(int(value), f"{value:g}")
        state_bn = {1: "নিরাপদ (+1)", 0: "নিরপেক্ষ (0)", -1: "ঝুঁকিপূর্ণ (-1)"}.get(int(value), f"{value:g}")
        return (
            f"{label_en} evaluated as {state_en}, which {effect_en}.",
            f"{label_bn} এর মান {state_bn} পাওয়া গেছে, যা {effect_bn}।",
        )

    if model_key == "phiusiil":
        if feature == "IsHTTPS":
            if value >= 0.5:
                return (
                    f"Active HTTPS encryption (1) {effect_en}.",
                    f"এই ওয়েবসাইটে নিরাপদ HTTPS এনক্রিপশন চালু আছে, যা {effect_bn}।",
                )
            return (
                f"Missing HTTPS encryption (0) strongly {effect_en}.",
                f"এই ওয়েবসাইটে নিরাপদ HTTPS এনক্রিপশন নেই, যা তীব্রভাবে {effect_bn}।",
            )
        if feature == "URLLength":
            if pushes_phish and value >= 55:
                return (
                    f"URL is unusually long ({int(value)} chars), which {effect_en}.",
                    f"URL-টি অস্বাভাবিকভাবে লম্বা ({int(value)} অক্ষর), যা {effect_bn}।",
                )
            return (
                f"Total URL length of {int(value)} characters {effect_en}.",
                f"URL-এর মোট দৈর্ঘ্য {int(value)} অক্ষর, যা {effect_bn}।",
            )
        if feature == "NoOfOtherSpecialCharsInURL":
            return (
                f"URL has {int(value)} non-alphanumeric symbols, which {effect_en}.",
                f"URL-এ {int(value)}টি অতিরিক্ত বিশেষ চিহ্ন রয়েছে, যা {effect_bn}।",
            )
        if feature == "SpacialCharRatioInURL":
            return (
                f"Special symbols represent {value * 100:.1f}% of the URL, which {effect_en}.",
                f"URL-এর {value * 100:.1f}% অংশ বিশেষ চিহ্ন দিয়ে গঠিত, যা {effect_bn}।",
            )
        if feature == "LetterRatioInURL":
            return (
                f"Alphabetic letters represent {value * 100:.1f}% of the URL, which {effect_en}.",
                f"URL-এর {value * 100:.1f}% অংশ সাধারণ বর্ণ, যা {effect_bn}।",
            )
        if feature == "NoOfSubDomain":
            return (
                f"Domain uses {int(value)} subdomain level(s), which {effect_en}.",
                f"ডোমেইনে {int(value)}টি সাবডোমেইন স্তর রয়েছে, যা {effect_bn}।",
            )
        if feature in ("DomainLength", "TLDLength"):
            return (
                f"{label_en} of {int(value)} characters {effect_en}.",
                f"{label_bn} {int(value)} অক্ষরের, যা {effect_bn}।",
            )
        if feature == "NoOfDegitsInURL":
            return (
                f"URL contains {int(value)} numeric digit(s), which {effect_en}.",
                f"URL-এ {int(value)}টি সংখ্যা রয়েছে, যা {effect_bn}।",
            )
        return (
            f"{label_en} ({value:g}) {effect_en}.",
            f"{label_bn}-এর মান {value:g}, যা {effect_bn}।",
        )

    # Mendeley
    if feature == "url_length":
        if pushes_phish and value >= 55:
            return (
                f"URL is unusually long ({int(value)} chars), which {effect_en}.",
                f"URL-টি অস্বাভাবিকভাবে লম্বা ({int(value)} অক্ষর), যা {effect_bn}।",
            )
        return (
            f"Total URL length of {int(value)} characters {effect_en}.",
            f"URL-এর মোট দৈর্ঘ্য {int(value)} অক্ষর, যা {effect_bn}।",
        )
    if feature in ("entropy_of_url", "entropy_of_domain"):
        tone_en = "elevated randomness" if value >= 4.1 else "structured/low randomness"
        tone_bn = "অস্বাভাবিক এলোমেলো অক্ষর" if value >= 4.1 else "স্বাভাবিক ও গোছানো গঠন"
        return (
            f"{label_en} is {value:.2f} bits ({tone_en}), which {effect_en}.",
            f"{label_bn} হলো {value:.2f} বিট ({tone_bn}), যা {effect_bn}।",
        )
    if feature == "domain_length":
        return (
            f"Domain name length of {int(value)} characters {effect_en}.",
            f"ডোমেইন নামের দৈর্ঘ্য {int(value)} অক্ষর, যা {effect_bn}।",
        )
    if feature == "average_subdomain_length":
        return (
            f"Average host label length of {value:.1f} characters {effect_en}.",
            f"সাবডোমেইনের গড় দৈর্ঘ্য {value:.1f} অক্ষর, যা {effect_bn}।",
        )
    if feature == "path_length":
        return (
            f"Path depth of {int(value)} segment(s) {effect_en}.",
            f"URL পাথের গভীরতা {int(value)} স্তরের, যা {effect_bn}।",
        )
    if feature in ("number_of_digits_in_url", "number_of_digits_in_domain"):
        return (
            f"{label_en} is {int(value)}, which {effect_en}.",
            f"{label_bn} হলো {int(value)}টি, যা {effect_bn}।",
        )
    if feature.startswith("having_"):
        state_en = "present" if value >= 0.5 else "absent"
        state_bn = "উপস্থিত" if value >= 0.5 else "অনুপস্থিত"
        return (
            f"{label_en} is {state_en}, which {effect_en}.",
            f"{label_bn} {state_bn} রয়েছে, যা {effect_bn}।",
        )
    return (
        f"{label_en} ({value:g}) {effect_en}.",
        f"{label_bn}-এর মান {value:g}, যা {effect_bn}।",
    )


class PhishGuardEngine:
    """Holds all 3 pre-trained models and their startup-cached SHAP TreeExplainers."""

    def __init__(self, project_root: Path) -> None:
        self.project_root = project_root
        self.models: Dict[str, Any] = {}
        self.explainers: Dict[str, shap.TreeExplainer] = {}
        self.feature_names: Dict[str, List[str]] = {}
        self.model_files: Dict[str, str] = {}
        self.startup_ms: float = 0.0
        self.loaded: bool = False

    def _resolve_model_path(self, spec: Dict[str, Any]) -> Path:
        candidates = [spec["filename"], *spec.get("fallback_filenames", [])]
        for fname in candidates:
            primary = self.project_root / "models" / fname
            if primary.exists():
                return primary
            fallback = self.project_root / fname
            if fallback.exists():
                return fallback
        raise FileNotFoundError(
            f"Pre-trained model for '{spec['key']}' not found. Checked: {', '.join(candidates)}"
        )

    def load(self) -> None:
        """Load all 3 .joblib models and initialize shap.TreeExplainer once at startup."""
        t0 = time.perf_counter()
        for key, spec in MODEL_SPECS.items():
            path = self._resolve_model_path(spec)
            model = joblib.load(path)
            self.models[key] = model
            self.feature_names[key] = list(model.feature_names_in_)
            self.model_files[key] = path.name
            self.explainers[key] = shap.TreeExplainer(model)
        self.startup_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        self.loaded = True

    def _extract_class1_shap(
        self, key: str, df: pd.DataFrame
    ) -> Tuple[np.ndarray, float]:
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
            reason_en, reason_bn = _human_readable_reasons(key, col, fval, sv)
            contributions.append(
                {
                    "feature": col,
                    "display_name": FEATURE_LABELS.get(col, col),
                    "display_name_bn": FEATURE_LABELS_BN.get(col, FEATURE_LABELS.get(col, col)),
                    "value": round(fval, 4) if not float(fval).is_integer() else int(fval),
                    "shap_value": round(sv, 6),
                    "abs_shap": abs(sv),
                    "direction": "phishing" if sv >= 0 else "legitimate",
                    "explanation": reason_en,
                    "explanation_bn": reason_bn,
                }
            )

        contributions.sort(key=lambda item: item["abs_shap"], reverse=True)
        top_items = []
        for item in contributions[:top_k]:
            clean = dict(item)
            clean.pop("abs_shap", None)
            top_items.append(clean)

        return {
            "base_value": round(base_val, 6),
            "shap_unit": MODEL_SPECS[key]["shap_unit"],
            "top_contributors": top_items,
            "summary_bullets": [i["explanation"] for i in top_items[:5] if abs(i["shap_value"]) > 1e-5],
            "summary_bullets_bn": [i["explanation_bn"] for i in top_items[:5] if abs(i["shap_value"]) > 1e-5],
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
            pred_label_bn = "ফিশিং" if p_phish >= 0.50 else "নিরাপদ"

            shap_payload = self._build_shap_payload(key, df, top_k=6) if include_shap else None
            m_latency = round((time.perf_counter() - t_m) * 1000.0, 2)

            spec = MODEL_SPECS[key]
            sub_en, sub_bn = self._build_short_subtitles(key, live_diag)

            formatted_features = [
                {
                    "feature": col,
                    "display_name": FEATURE_LABELS.get(col, col),
                    "display_name_bn": FEATURE_LABELS_BN.get(col, FEATURE_LABELS.get(col, col)),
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
                "name_bn": spec["name_bn"],
                "full_name": spec["full_name"],
                "model_file": self.model_files.get(key, spec["filename"]),
                "dataset": spec["dataset"],
                "algorithm": spec["algorithm"],
                "short_subtitle": sub_en,
                "short_subtitle_bn": sub_bn,
                "feature_scope": sub_en,
                "feature_count": len(self.feature_names[key]),
                "test_accuracy": spec["test_accuracy"],
                "test_f1": spec["test_f1"],
                "weight": spec["weight"],
                "phishing_probability": round(p_phish, 6),
                "legitimate_probability": round(1.0 - p_phish, 6),
                "prediction": pred_label,
                "prediction_bn": pred_label_bn,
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
    def _build_short_subtitles(key: str, live_diag: Dict[str, Any]) -> Tuple[str, str]:
        if key == "mendeley":
            return "41 lexical features · Instant", "৪১টি URL ফিচার · তাৎক্ষণিক"
        if key == "phiusiil":
            return "18 pure URL features · Instant", "১৮টি বিশুদ্ধ URL ফিচার · তাৎক্ষণিক"
        if not live_diag.get("live_fetch_enabled"):
            return "30 hybrid rules · Fast offline", "৩০টি হাইব্রিড নিয়ম · দ্রুত অফলাইন"
        if live_diag.get("html_fetched"):
            return "30 hybrid features · Live DOM", "৩০টি হাইব্রিড ফিচার · লাইভ DOM"
        if live_diag.get("bot_protected"):
            return "30 hybrid features · TLS live", "৩০টি হাইব্রিড ফিচার · লাইভ TLS"
        return "30 hybrid features · Fallback", "৩০টি হাইব্রিড ফিচার · ফলব্যাক"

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
