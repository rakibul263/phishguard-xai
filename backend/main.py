"""
FastAPI backend for PhishGuard XAI — Multi-Dataset Explainable Phishing URL Detector.
Includes URL analysis, SMS/WhatsApp embedded link extraction & analysis,
batch CSV analysis, thesis metrics, and Chrome/Edge extension CORS support.
"""

from __future__ import annotations

import csv
import io
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Literal
from urllib.parse import urlparse

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend.explainer import PhishGuardEngine
from backend.feature_extractors import _SHORTENER_PATTERN, normalize_url
from backend.fusion_engine import RISK_LABELS_BN, classify_risk
from backend.thesis_data import get_thesis_metrics

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIR = PROJECT_ROOT / "frontend"

engine = PhishGuardEngine(project_root=PROJECT_ROOT)

# Robust URL extractor for raw SMS / WhatsApp text (excludes Bengali dari ।, Unicode quotes, brackets)
_SMS_URL_REGEX = re.compile(
    r"(?:"
    r"https?://[^\s<>\"'\)\]\u0964\u0965\u201c\u201d\u2018\u2019»]+"
    r"|www\.[a-zA-Z0-9\-]+(?:\.[a-zA-Z0-9\-]+)+(?:/[^\s<>\"'\)\]\u0964\u0965\u201c\u201d\u2018\u2019»]*)?"
    r"|(?:(?<=^)|(?<=[\s(\[{\"':\u201c\u2018]))"
    r"(?:\d{1,3}(?:\.\d{1,3}){3}|[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9\-]+)*\.[a-zA-Z]{2,12})"
    r"(?::\d{2,5})?(?:/[^\s<>\"'\)\]\u0964\u0965\u201c\u201d\u2018\u2019»]*)?"
    r")",
    re.IGNORECASE,
)


def extract_urls_from_sms(message: str) -> List[Dict[str, Any]]:
    """Extract, clean, deduplicate, and classify embedded URLs from raw SMS text."""
    seen: set[str] = set()
    extracted: List[Dict[str, Any]] = []

    for match in _SMS_URL_REGEX.finditer(message or ""):
        raw = match.group(0).strip()
        cleaned = raw.rstrip(".,!?;:'\")]}»।॥“”‘’")
        if not cleaned or ("@" in cleaned and not cleaned.lower().startswith(("http://", "https://"))):
            continue
        try:
            norm_url, scheme_added = normalize_url(cleaned)
        except ValueError:
            continue

        host = (urlparse(norm_url).hostname or "").lower()
        if not host or "." not in host:
            continue

        key = norm_url.lower()
        if key in seen:
            continue
        seen.add(key)

        is_shortener = bool(_SHORTENER_PATTERN.search(host))
        extracted.append(
            {
                "raw_token": cleaned,
                "normalized_url": norm_url,
                "scheme_auto_added": scheme_added,
                "is_shortener": is_shortener,
                "start": match.start(),
                "end": match.start() + len(cleaned),
            }
        )

    return extracted


@asynccontextmanager
async def lifespan(_app: FastAPI):
    engine.load()
    yield


app = FastAPI(
    title="PhishGuard XAI API",
    description="Multi-Dataset Explainable Phishing URL Detector with Consensus-Aware Fusion, SMS/QR support, and TreeSHAP.",
    version="3.0.0",
    lifespan=lifespan,
)

# Allow browser web app + Chrome/Edge/Firefox extensions seamlessly
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_origin_regex=r"^(chrome-extension|moz-extension|safari-web-extension)://.*$",
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class AnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048, description="Target URL to analyze")
    fusion_mode: Literal["consensus", "weighted", "average"] = Field(
        default="consensus",
        description="Fusion mode: 'consensus' (default), 'weighted', or 'average'",
    )
    live_fetch: bool = Field(
        default=True,
        description="Enable live DNS, TLS, and HTML inspection for UCI Hybrid (3s timeout)",
    )


class AnalyzeSmsRequest(BaseModel):
    message: str = Field(..., min_length=2, max_length=5000, description="Raw SMS or chat message text")
    fusion_mode: Literal["consensus", "weighted", "average"] = Field(
        default="consensus",
        description="Fusion mode: 'consensus' (default), 'weighted', or 'average'",
    )
    live_fetch: bool = Field(
        default=False,
        description="Enable live DNS/TLS/HTML fetch for extracted SMS URLs (default false for fast scanning)",
    )


@app.get("/api/health")
def health_check() -> Dict[str, Any]:
    if not engine.loaded:
        engine.load()
    return {
        "status": "ok",
        "startup_ms": engine.startup_ms,
        "models_loaded": {
            key: {
                "n_features": len(cols),
                "estimator": type(engine.models[key]).__name__,
                "file": engine.model_files.get(key),
            }
            for key, cols in engine.feature_names.items()
        },
    }


@app.post("/api/analyze")
def analyze_url(payload: AnalyzeRequest) -> Dict[str, Any]:
    if not engine.loaded:
        engine.load()
    try:
        normalized_url, scheme_added = normalize_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    result = engine.predict_single(
        url=normalized_url,
        fusion_mode=payload.fusion_mode,
        live_fetch=payload.live_fetch,
        include_shap=True,
    )
    result["input_url"] = payload.url.strip()
    result["scheme_auto_added"] = scheme_added
    return result


@app.post("/api/analyze-sms")
def analyze_sms(payload: AnalyzeSmsRequest) -> Dict[str, Any]:
    """Extract all URLs from a raw SMS/WhatsApp message and analyze each with 3-model Fusion + SHAP."""
    if not engine.loaded:
        engine.load()

    t0 = time.perf_counter()
    raw_msg = payload.message.strip()
    found = extract_urls_from_sms(raw_msg)

    if not found:
        return {
            "message": raw_msg,
            "links_found": 0,
            "shortener_detected": False,
            "overall_risk_level": "No Links Found",
            "overall_risk_level_bn": "কোনো লিংক পাওয়া যায়নি",
            "overall_verdict": "No Links",
            "max_probability": 0.0,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "links": [],
        }

    analyzed_links: List[Dict[str, Any]] = []
    max_prob = 0.0
    any_shortener = False

    for item in found[:20]:  # cap to 20 unique URLs per SMS
        analysis = engine.predict_single(
            url=item["normalized_url"],
            fusion_mode=payload.fusion_mode,
            live_fetch=payload.live_fetch,
            include_shap=True,
        )
        analysis["input_url"] = item["raw_token"]
        analysis["scheme_auto_added"] = item["scheme_auto_added"]
        prob = float(analysis["fused_probability"])
        if prob > max_prob:
            max_prob = prob
        if item["is_shortener"]:
            any_shortener = True

        analyzed_links.append(
            {
                "raw_token": item["raw_token"],
                "normalized_url": item["normalized_url"],
                "scheme_auto_added": item["scheme_auto_added"],
                "is_shortener": item["is_shortener"],
                "start": item["start"],
                "end": item["end"],
                "risk_level": analysis["risk_level"],
                "risk_level_bn": analysis["risk_level_bn"],
                "fused_probability": analysis["fused_probability"],
                "consensus_label": analysis["consensus_label"],
                "consensus_label_bn": analysis["consensus_label_bn"],
                "analysis": analysis,
            }
        )

    overall_risk, overall_verdict = classify_risk(max_prob)
    total_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "message": raw_msg,
        "links_found": len(analyzed_links),
        "shortener_detected": any_shortener,
        "overall_risk_level": overall_risk,
        "overall_risk_level_bn": RISK_LABELS_BN[overall_risk],
        "overall_verdict": overall_verdict,
        "max_probability": round(max_prob, 6),
        "latency_ms": total_ms,
        "links": analyzed_links,
    }


@app.post("/api/batch-analyze")
async def batch_analyze(
    file: UploadFile = File(...),
    fusion_mode: Literal["consensus", "weighted", "average"] = Form("consensus"),
    live_fetch: bool = Form(False),
    response_format: Literal["json", "csv"] = Query("json", alias="format"),
):
    if not engine.loaded:
        engine.load()
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Please upload a valid .csv file.")

    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded CSV file is empty.")

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw_bytes.decode("latin-1")

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise HTTPException(status_code=400, detail="CSV file is missing a header row.")

    url_col = None
    for col in reader.fieldnames:
        if col and col.strip().lower() in ("url", "urls", "website", "link"):
            url_col = col
            break
    if not url_col:
        raise HTTPException(
            status_code=400,
            detail=f"CSV must contain a 'url' column. Found: {', '.join(reader.fieldnames)}",
        )

    rows_input: List[str] = [
        (row.get(url_col) or "").strip()
        for row in reader
        if (row.get(url_col) or "").strip()
    ]
    if not rows_input:
        raise HTTPException(status_code=400, detail="No URLs found in the 'url' column.")
    if len(rows_input) > 500:
        raise HTTPException(status_code=400, detail="Batch limit is 500 URLs per upload.")

    t0 = time.perf_counter()
    results: List[Dict[str, Any]] = []
    safe_count = suspicious_count = phishing_count = error_count = 0

    for idx, raw_u in enumerate(rows_input, start=1):
        try:
            norm_u, _ = normalize_url(raw_u)
            pred = engine.predict_single(
                url=norm_u,
                fusion_mode=fusion_mode,
                live_fetch=live_fetch,
                include_shap=False,
            )
            rl = pred["risk_level"]
            if rl == "Safe":
                safe_count += 1
            elif rl == "Suspicious":
                suspicious_count += 1
            else:
                phishing_count += 1

            results.append(
                {
                    "row": idx,
                    "url": norm_u,
                    "verdict": pred["verdict"],
                    "risk_level": rl,
                    "fused_probability": round(pred["fused_probability"], 4),
                    "consensus": pred["consensus_label"],
                    "mendeley_prob": round(pred["models"]["mendeley"]["phishing_probability"], 4),
                    "uci_prob": round(pred["models"]["uci"]["phishing_probability"], 4),
                    "phiusiil_prob": round(pred["models"]["phiusiil"]["phishing_probability"], 4),
                    "latency_ms": pred["latency_ms"],
                    "error": "",
                }
            )
        except Exception as exc:
            error_count += 1
            results.append(
                {
                    "row": idx,
                    "url": raw_u,
                    "verdict": "Error",
                    "risk_level": "Error",
                    "fused_probability": None,
                    "consensus": "Error",
                    "mendeley_prob": None,
                    "uci_prob": None,
                    "phiusiil_prob": None,
                    "latency_ms": 0.0,
                    "error": str(exc),
                }
            )

    total_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    csv_buf = io.StringIO()
    fieldnames = [
        "row",
        "url",
        "verdict",
        "risk_level",
        "fused_probability",
        "consensus",
        "mendeley_prob",
        "uci_prob",
        "phiusiil_prob",
        "latency_ms",
        "error",
    ]
    writer = csv.DictWriter(csv_buf, fieldnames=fieldnames)
    writer.writeheader()
    for item in results:
        writer.writerow(item)
    csv_content = csv_buf.getvalue()

    if response_format == "csv":
        return StreamingResponse(
            io.BytesIO(csv_content.encode("utf-8")),
            media_type="text/csv",
            headers={
                "Content-Disposition": 'attachment; filename="phishguard_batch_results.csv"'
            },
        )

    return {
        "filename": file.filename,
        "fusion_mode": fusion_mode,
        "live_fetch": live_fetch,
        "total_urls": len(results),
        "summary": {
            "safe": safe_count,
            "suspicious": suspicious_count,
            "high_risk_phishing": phishing_count,
            "flagged": suspicious_count + phishing_count,
            "errors": error_count,
        },
        "total_latency_ms": total_ms,
        "results": results,
        "csv_content": csv_content,
    }


@app.get("/api/thesis-metrics")
def thesis_metrics() -> Dict[str, Any]:
    return get_thesis_metrics()


if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/")
def serve_index():
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Frontend not found.")
    return FileResponse(str(index_path))
