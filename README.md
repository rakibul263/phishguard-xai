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

# PhishGuard XAI: Multi-Dataset Explainable Phishing URL Detector

A thesis-grade, production-ready web application combining **three pre-trained scikit-learn models** trained across **370,614 unique URLs** with **Consensus-Aware Multi-Model Fusion**, **real-time TreeSHAP explainability**, and a **Liquid Glass Dark/Light UI**.

## Deployed Models (`1 = Phishing`, `0 = Legitimate`)

| # | Model File | Dataset | Unique Samples | Features | Test Accuracy | F1 Score |
|---|---|---|---|---:|---:|---:|
| 1 | `models/dataset1_mendeley_RandomForest_model.joblib` | Mendeley Phishing Detection | 129,778 | 41 lexical URL | 90.29% | 89.79% |
| 2 | `models/dataset2_uci_phishing_websites_HistGradientBoosting_model.joblib` | UCI Phishing Websites | 5,849 | 30 hybrid URL/SSL/DNS/HTML | 95.73% | 95.81% |
| 3 | `models/dataset3_phiusiil_optimized_URLOnly_HGB_model.joblib` | UCI PhiUSIIL Optimized (Scenario C) | 234,987 | 18 leakage-free pure URL | 99.66% | 99.60% ± 0.03% (5-Fold CV) |

## Run Locally
```bash
pip install -r requirements.txt
uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload
```
Open [http://localhost:8000](http://localhost:8000).

## Free Deployment (Hugging Face Spaces — Free Gradio SDK)
This repository is pre-configured with `sdk: gradio` and `app_file: app.py` so it deploys **100% Free** on Hugging Face Spaces (`CPU basic · 2 vCPU · 16 GB RAM`) with the full Liquid Glass UI served at `/` and FastAPI endpoints at `/api/*`.
