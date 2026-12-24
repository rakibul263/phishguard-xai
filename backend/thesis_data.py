"""
Verified thesis experimental benchmarks, exact confusion matrices,
PhiUSIIL data leakage & ablation study, and SHAP vs. LIME findings.
"""

from __future__ import annotations

from typing import Any, Dict


def get_thesis_metrics() -> Dict[str, Any]:
    """Return exact verified thesis findings for the Research Dashboard."""
    return {
        "project_title": "Explainable Machine Learning for Phishing Website Detection",
        "label_convention": {"0": "Legitimate", "1": "Phishing"},
        "fusion_config": {
            "default_mode": "consensus",
            "raw_accuracy_weights": {
                "mendeley": 0.9029,
                "uci": 0.9573,
                "phiusiil": 0.9966,
            },
        },
        "datasets": [
            {
                "id": "mendeley",
                "name": "Mendeley Phishing Detection",
                "name_bn": "Mendeley ফিশিং ডিটেকশন ডেটাসেট",
                "short_name": "Mendeley (RF)",
                "model_name": "Random Forest",
                "model_file": "dataset1_mendeley_RandomForest_5fold_model.joblib",
                "raw_samples": 247_950,
                "unique_samples": 129_778,
                "class_breakdown": "63,023 Phishing · 66,755 Legitimate",
                "feature_count": 41,
                "feature_type": "Lexical URL Features",
                "test_accuracy": 90.29,
                "test_f1": 89.79,
                "precision": 91.72,
                "recall": 87.93,
                "cv_summary": "Stratified 80:20 Holdout Split (25,956 test samples)",
                "cv_summary_bn": "৮০:২০ স্ট্র্যাটিফায়েড টেস্ট স্প্লিট (২৫,৯৫৬ স্যাম্পল)",
                "strengths": "Zero network dependency; resilient on offline or ephemeral phishing domains.",
                "limitations": "Cannot verify live TLS certificates or inspect DOM credential forms.",
                "all_models": [
                    {"model": "Random Forest", "accuracy": 90.29},
                    {"model": "HistGradientBoosting", "accuracy": 88.78},
                    {"model": "MLP", "accuracy": 88.75},
                    {"model": "Decision Tree", "accuracy": 85.96},
                    {"model": "Logistic Regression", "accuracy": 79.93},
                ],
                "confusion_matrix": {
                    "tn": 12_351,
                    "fp": 1_000,
                    "fn": 1_521,
                    "tp": 11_084,
                    "test_size": 25_956,
                },
            },
            {
                "id": "uci",
                "name": "UCI Phishing Websites",
                "name_bn": "UCI ফিশিং ওয়েবসাইট ডেটাসেট",
                "short_name": "UCI Hybrid (HGB)",
                "model_name": "HistGradientBoosting",
                "model_file": "dataset2_uci_phishing_websites_HistGradientBoosting_5fold_model.joblib",
                "raw_samples": 11_055,
                "unique_samples": 5_849,
                "class_breakdown": "3,019 Phishing · 2,830 Legitimate",
                "feature_count": 30,
                "feature_type": "Hybrid URL, SSL, DNS & HTML in {-1, 0, 1}",
                "test_accuracy": 95.73,
                "test_f1": 95.81,
                "precision": 96.95,
                "recall": 94.70,
                "cv_summary": "Stratified 80:20 Holdout Split (1,170 test samples)",
                "cv_summary_bn": "৮০:২০ স্ট্র্যাটিফায়েড টেস্ট স্প্লিট (১,১৭০ স্যাম্পল)",
                "strengths": "Captures live TLS certificate trust, anchor destinations, and form handlers.",
                "limitations": "Smaller sample count; deprecated external metrics require neutral 0 fallback.",
                "all_models": [
                    {"model": "HistGradientBoosting", "accuracy": 95.73},
                    {"model": "Random Forest", "accuracy": 93.93},
                    {"model": "MLP", "accuracy": 93.76},
                    {"model": "Logistic Regression", "accuracy": 91.79},
                    {"model": "Decision Tree", "accuracy": 91.11},
                ],
                "confusion_matrix": {
                    "tn": 548,
                    "fp": 18,
                    "fn": 32,
                    "tp": 572,
                    "test_size": 1_170,
                },
            },
            {
                "id": "phiusiil",
                "name": "UCI PhiUSIIL Optimized",
                "name_bn": "UCI PhiUSIIL অপ্টিমাইজড ডেটাসেট",
                "short_name": "PhiUSIIL URL (HGB)",
                "model_name": "Regularized HistGradientBoosting",
                "model_file": "dataset3_phiusiil_live_aligned_URLOnly_HGB_5fold_model.joblib",
                "raw_samples": 235_795,
                "unique_samples": 234_987,
                "class_breakdown": "100,945 Phishing · 134,850 Legitimate (raw)",
                "feature_count": 18,
                "feature_type": "Leakage-Free Pure URL Features (Scenario C)",
                "test_accuracy": 99.66,
                "test_f1": 99.60,
                "precision": 99.91,
                "recall": 99.29,
                "train_accuracy": 99.69,
                "roc_auc": 99.88,
                "cv_summary": "5-Fold Stratified CV F1: 99.60 ± 0.03% · ROC-AUC: 99.88%",
                "cv_summary_bn": "৫-ফোল্ড CV F1: 99.60 ± 0.03% · ROC-AUC: 99.88%",
                "strengths": "Highest precision (99.91%) & sub-millisecond inference after leakage remediation.",
                "limitations": "Legitimate corpus skews toward root homepages; mitigated via Consensus-Aware Fusion.",
                "all_models": [
                    {"model": "Scenario A (RF, 50f w/ Leakage)", "accuracy": 100.00},
                    {"model": "Scenario B (RF, 44f Hybrid)", "accuracy": 99.98},
                    {"model": "Scenario C (HGB, 18f URL-Only)", "accuracy": 99.66},
                ],
                "confusion_matrix": {
                    "tn": 26_953,
                    "fp": 17,
                    "fn": 143,
                    "tp": 19_885,
                    "test_size": 46_998,
                },
            },
        ],
        "phiusiil_leakage_audit": {
            "headline": "Target Leakage Audit: URLSimilarityIndex == 100",
            "summary": (
                "Baseline models on all 50 numerical PhiUSIIL features reached 100.00% test accuracy "
                "(RF, HGB, DT). Auditing revealed that URLSimilarityIndex == 100 occurred in 134,850 "
                "of 134,850 (100%) legitimate records versus only 786 phishing records (100,159 phishing "
                "records scored < 100). We dropped 808 duplicates and 2 collinear features (> 0.95): "
                "NoOfLettersInURL and URLTitleMatchScore."
            ),
            "summary_bn": (
                "PhiUSIIL-এর ৫০টি ফিচার নিয়ে বেসলাইন মডেল (RF, HGB, DT) ১০০.০০% অ্যাকুরেসি দেখালেও "
                "অডিটে ধরা পড়ে যে URLSimilarityIndex == 100 শতভাগ নিরাপদ স্যাম্পলে (১,৩৪,৮৫০ / ১,৩৪,৮৫০) "
                "বিদ্যমান, কিন্তু ফিশিং স্যাম্পলে মাত্র ৭৮৬টিতে (১,০০,১৫৯টিতে < 100)। তাই ৮০৮টি ডুপ্লিকেট "
                "এবং ২টি কোলিনিয়ার ফিচার (> 0.95: NoOfLettersInURL, URLTitleMatchScore) বাদ দেওয়া হয়েছে।"
            ),
            "similarity_index_100": {
                "legitimate_exact_100": 134_850,
                "legitimate_total": 134_850,
                "legitimate_pct": 100.00,
                "phishing_exact_100": 786,
                "phishing_total": 100_945,
                "phishing_below_100": 100_159,
                "phishing_pct": 0.78,
            },
            "ablation_scenarios": [
                {
                    "scenario": "Scenario A",
                    "title": "Full Schema (With Leakage)",
                    "title_bn": "পূর্ণ ৫০ ফিচার (লিকেজসহ)",
                    "features_used": 50,
                    "test_accuracy": 100.00,
                    "cv_f1": "100.00 ± 0.00%",
                    "status": "Target Leakage",
                    "status_bn": "টার্গেট লিকেজ",
                    "description": (
                        "Random Forest on all 50 raw features including URLSimilarityIndex. "
                        "Artificially inflated by deterministic label leakage."
                    ),
                    "description_bn": (
                        "URLSimilarityIndex সহ ৫০টি ফিচারে Random Forest — ডেটা লিকেজের কারণে "
                        "কৃত্রিমভাবে ১০০% অ্যাকুরেসি দেখায়।"
                    ),
                },
                {
                    "scenario": "Scenario B",
                    "title": "Leakage-Free Hybrid",
                    "title_bn": "লিকেজ-মুক্ত হাইব্রিড",
                    "features_used": 44,
                    "test_accuracy": 99.98,
                    "cv_f1": "99.98 ± 0.01%",
                    "roc_auc": "99.9997%",
                    "status": "Crawl-Dependent",
                    "status_bn": "ক্রল-নির্ভর",
                    "description": (
                        "Removes URLSimilarityIndex, duplicates, and collinearity while retaining "
                        "HTML/DOM attributes unavailable for offline or bot-blocked URLs."
                    ),
                    "description_bn": (
                        "লিকেজ, ডুপ্লিকেট ও কোলিনিয়ার ফিচার বাদ দেওয়া হয়েছে, তবে অফলাইন বা বট-ব্লকড "
                        "সাইটে অনুপস্থিত HTML/DOM ফিচার থেকে যায়।"
                    ),
                },
                {
                    "scenario": "Scenario C",
                    "title": "Pure URL-Only (Deployed)",
                    "title_bn": "বিশুদ্ধ URL-অনলি (ডিপ্লয়েড)",
                    "features_used": 18,
                    "test_accuracy": 99.66,
                    "cv_f1": "99.60 ± 0.03%",
                    "roc_auc": "99.88%",
                    "status": "Production Valid",
                    "status_bn": "প্রোডাকশন বৈধ",
                    "description": (
                        "Regularized HistGradientBoosting on 18 pure URL features (Train Acc 99.69%, "
                        "Precision 99.91%, Recall 99.29%) with zero live crawl dependency."
                    ),
                    "description_bn": (
                        "১৮টি বিশুদ্ধ URL ফিচারে Regularized HistGradientBoosting (প্রিসিশন ৯৯.৯১%, "
                        "রিকল ৯৯.২৯%) — কোনো লাইভ ক্রলিং ছাড়াই রিয়েল-টাইম কাজ করে।"
                    ),
                },
            ],
        },
        "xai_comparison": {
            "title": "SHAP vs. LIME Interpretability Finding",
            "title_bn": "SHAP বনাম LIME ব্যাখ্যাযোগ্যতা বিশ্লেষণ",
            "summary": (
                "Default tabular LIME relies on quartile discretization (25th / 50th / 75th percentiles), "
                "which collapses on skewed binary and threshold-driven cybersecurity features such as "
                "IsHTTPS and URLSimilarityIndex. By contrast, TreeSHAP computes exact game-theoretic "
                "attributions directly along internal tree split paths, producing faithful, consistent "
                "explanations across all three datasets."
            ),
            "summary_bn": (
                "ডিফল্ট LIME কোয়ার্টাইল ডিসক্রিটাইজেশন (২৫%, ৫০%, ৭৫%) ব্যবহার করায় IsHTTPS ও "
                "URLSimilarityIndex-এর মতো বাইনারি ও থ্রেশহোল্ড ফিচারের সঠিক প্রভাব ধরতে ব্যর্থ হয়। "
                "বিপরীতে TreeSHAP সরাসরি ট্রি-স্প্লিট থেকে নিখুঁত গেম-থিওরিটিক ব্যাখ্যা প্রদান করে।"
            ),
            "top_indicators": {
                "mendeley": [
                    "url_length",
                    "average_subdomain_length",
                    "number_of_digits_in_url",
                    "number_of_digits_in_domain",
                ],
                "uci": [
                    "url_of_anchor",
                    "sslfinal_state",
                    "prefix_suffix",
                    "sfh",
                    "links_in_tags",
                ],
                "phiusiil": [
                    "IsHTTPS",
                    "URLLength",
                    "LetterRatioInURL",
                    "NoOfOtherSpecialCharsInURL",
                    "DomainLength",
                ],
            },
        },
        "methodology_notes": [
            "All three models use standardized binary labels: 1 = Phishing, 0 = Legitimate.",
            "Strict exact deduplication was performed prior to stratified 80:20 train-test splitting.",
            "Consensus-Aware Fusion adapts PhiUSIIL weight on deep HTTPS URLs and applies trimmed outlier damping when 2/3 models confidently predict Legitimate (< 25%) against a > 70% outlier.",
        ],
    }
