---
title: PhishGuard XAI
emoji: 🛡️
colorFrom: gray
colorTo: blue
sdk: gradio
sdk_version: 5.23.0
python_version: 3.11
app_file: app.py
pinned: false
---

# PhishGuard XAI — Multi-Dataset Explainable Phishing Website Detector

An explainable phishing website detector combining **three pre-trained 5-fold scikit-learn models** trained across **370,614 unique URLs** with **Consensus-Aware Multi-Model Fusion**, **real-time TreeSHAP plain-English explanations**, and a **mobile-responsive Liquid Glass Light/Dark UI**.

## Deployed 5-Fold Models (`1 = Phishing`, `0 = Legitimate`)

| # | Model File | Dataset | Unique Samples | Features | Test Accuracy | F1 Score |
|---|---|---|---|---:|---:|---:|
| 1 | `models/dataset1_mendeley_RandomForest_5fold_model.joblib` | Mendeley Phishing Detection | 129,778 | 41 lexical URL | 90.29% | 89.79% |
| 2 | `models/dataset2_uci_phishing_websites_HistGradientBoosting_5fold_model.joblib` | UCI Phishing Websites | 5,849 | 30 hybrid URL/SSL/DNS/HTML | 95.73% | 95.81% |
| 3 | `models/dataset3_phiusiil_live_aligned_URLOnly_HGB_5fold_model.joblib` | UCI PhiUSIIL Optimized (Scenario C) | 234,987 | 18 live-aligned pure URL | 99.66% | 99.60% ± 0.03% (5-Fold CV) |

## Key Features
- **Live URL Scanner:** 3-model Consensus-Aware Fusion (`0–44% Safe`, `45–69% Suspicious`, `70–100% High Risk Phishing`), live DNS/TLS/HTML check (3s timeout with SSRF guard), Top-6 TreeSHAP chart and plain-English reasons, JSON export, and clean Print/PDF report.
- **Project Analysis & Data Audit:** Interactive charts comparing all 3 datasets, the PhiUSIIL `URLSimilarityIndex == 100` data leakage & ablation study (Scenario A → B → C), test confusion matrices, and TreeSHAP vs. LIME interpretability analysis.

## Run Locally
```bash
pip install -r requirements.txt
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```
Open [http://127.0.0.1:8000](http://127.0.0.1:8000) in your browser.
