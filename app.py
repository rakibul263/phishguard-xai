"""
Hugging Face Spaces (Free Gradio + ZeroGPU SDK) entrypoint for PhishGuard XAI.

Serves the full Liquid Glass web interface + FastAPI REST API at root (`/`)
and mounts a companion Gradio interface at `/gradio` on port 7860.
"""

from __future__ import annotations

import os
import uvicorn
import gradio as gr

try:
    import spaces
except ImportError:
    class _FallbackSpaces:
        @staticmethod
        def GPU(fn=None, **_kwargs):
            return fn if fn is not None else (lambda f: f)

    spaces = _FallbackSpaces()

from backend.main import app as fastapi_app, engine
from backend.feature_extractors import normalize_url

os.environ.setdefault("GRADIO_ANALYTICS_ENABLED", "False")


@spaces.GPU
def _gradio_quick_scan(url: str, fusion_mode: str, live_fetch: bool) -> str:
    """Companion Gradio inspection endpoint available at /gradio."""
    if not engine.loaded:
        engine.load()
    try:
        norm_url, _ = normalize_url(url)
    except ValueError as exc:
        return f"Invalid URL: {exc}"

    res = engine.predict_single(
        url=norm_url,
        fusion_mode=fusion_mode,
        live_fetch=live_fetch,
        include_shap=False,
    )
    lines = [
        f"Verdict: {res['risk_level']} ({res['fused_probability'] * 100:.1f}%)",
        f"Consensus: {res['consensus_label']}",
        f"Mendeley Lexical RF: {res['models']['mendeley']['phishing_probability'] * 100:.1f}%",
        f"UCI Hybrid HGB: {res['models']['uci']['phishing_probability'] * 100:.1f}%",
        f"PhiUSIIL URL-Only HGB: {res['models']['phiusiil']['phishing_probability'] * 100:.1f}%",
    ]
    if res.get("disagreement_note"):
        lines.append(f"Note: {res['disagreement_note']['message']}")
    return "\n".join(lines)


with gr.Blocks(title="PhishGuard XAI — Companion API") as gradio_demo:
    gr.Markdown("## PhishGuard XAI — Quick Inspection (Full Liquid Glass UI is at `/`)")
    with gr.Row():
        url_in = gr.Textbox(label="URL", placeholder="https://example.com")
        mode_in = gr.Dropdown(
            choices=["consensus", "weighted", "average"],
            value="consensus",
            label="Fusion Mode",
        )
        live_in = gr.Checkbox(value=True, label="Live DNS/HTML Check (3s)")
    scan_btn = gr.Button("Analyze URL", variant="primary")
    out_box = gr.Textbox(label="Result", lines=6)
    scan_btn.click(_gradio_quick_scan, inputs=[url_in, mode_in, live_in], outputs=out_box)

# Mount Gradio at /gradio so our Liquid Glass UI remains at root `/`
app = gr.mount_gradio_app(fastapi_app, gradio_demo, path="/gradio")

if __name__ == "__main__":
    port = int(os.environ.get("GRADIO_SERVER_PORT", "7860"))
    uvicorn.run(app, host="0.0.0.0", port=port)
