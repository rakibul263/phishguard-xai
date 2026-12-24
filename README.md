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

A production-ready, thesis-grade cybersecurity platform combining **three pre-trained 5-fold scikit-learn models** trained across **370,614 unique URLs** with **Consensus-Aware Multi-Model Fusion**, **real-time TreeSHAP explainability (EN / বাংলা)**, **SMS & QR Code scanning**, a **Liquid Glass Light/Dark UI**, and an **automatic Chrome/Edge Manifest V3 Browser Extension**.

## Deployed 5-Fold Models (`1 = Phishing`, `0 = Legitimate`)

| # | Model File | Dataset | Unique Samples | Features | Test Accuracy | F1 Score |
|---|---|---|---|---:|---:|---:|
| 1 | `models/dataset1_mendeley_RandomForest_5fold_model.joblib` | Mendeley Phishing Detection | 129,778 | 41 lexical URL | 90.29% | 89.79% |
| 2 | `models/dataset2_uci_phishing_websites_HistGradientBoosting_5fold_model.joblib` | UCI Phishing Websites | 5,849 | 30 hybrid URL/SSL/DNS/HTML | 95.73% | 95.81% |
| 3 | `models/dataset3_phiusiil_live_aligned_URLOnly_HGB_5fold_model.joblib` | UCI PhiUSIIL Optimized (Scenario C) | 234,987 | 18 live-aligned pure URL | 99.66% | 99.60% ± 0.03% (5-Fold CV) |

## Key Features
- **Live URL Scanner:** 3-model Consensus-Aware Fusion (`0–44.9% Safe`, `45–69.9% Suspicious`, `70–100% High Risk Phishing`), SSRF-protected live DNS/TLS/HTML check (3s timeout), Top-6 TreeSHAP chart & reasons, JSON export, and standalone Print/PDF report.
- **SMS / WhatsApp Link Scanner (`POST /api/analyze-sms`):** Extracts full URLs, bare domains (`bkash-verify-kyc.xyz/login`), IPs, and shorteners (`bit.ly`) even from Bengali text with `।` punctuation.
- **QR Code Scanner:** Client-side QR image upload and live camera decoding (`jsQR`) that safely displays payloads without auto-opening links and automatically scans extracted URLs.
- **Full EN / বাংলা Bilingual Interface:** Instant language toggle across tabs, verdicts (`নিরাপদ`, `সন্দেহজনক`, `উচ্চ ঝুঁকিপূর্ণ ফিশিং`), SHAP feature labels/explanations, and Thesis Analytics.
- **Chrome / Edge Manifest V3 Extension (`extension/`):** Automatic background scanning on page navigation with 10-min TTL caching, `SAFE`/`WARN`/`RISK` toolbar badges, isolated Shadow DOM warning banner, and bilingual popup.

## Run Locally
```bash
pip install -r requirements.txt
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```
Open [http://127.0.0.1:8000](http://127.0.0.1:8000) in your browser.

## Load the Chrome / Edge Extension
1. Open `chrome://extensions` (or `edge://extensions`) and enable **Developer mode**.
2. Click **Load unpacked** and select the `extension/` folder.
3. By default it connects to `http://127.0.0.1:8000`, or you can point the popup API URL to your deployed Hugging Face Space (`https://emptystack-phishguard-xai.hf.space`).
