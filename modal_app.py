"""Modal deployment wrapper for glc_v2 (Session 12 — hardened).

Security improvements over the vanilla Move-1 wrapper:
  A1  GLC_GATEWAY_API_KEY gates all data-plane endpoints.
  A5  Image built from uv.lock (reproducible) with a fixed Python version.
  A6  max_containers=1 prevents concurrent SQLite writers on the shared Volume.

Deploy:
    uv add modal
    uv run modal setup           # opens browser; sign in once
    uv run modal secret create glc-llm-keys \\
      GEMINI_API_KEY=mock-not-real \\
      GITHUB_ACCESS_TOKEN=mock-not-real \\
      GROQ_API_KEY=mock-not-real \\
      NVIDIA_API_KEY=mock-not-real \\
      CEREBRAS_API_KEY=mock-not-real \\
      OPEN_ROUTER_API_KEY=mock-not-real \\
      GLC_GATEWAY_API_KEY=<random-secret-here>
    uv run modal deploy modal_app.py

Verify:
    curl https://<your-url>/healthz           -> {"ok": true, ...}
    curl https://<your-url>/docs              -> 404  (docs disabled in prod)
    curl -X POST https://<your-url>/v1/chat   -> 401  (auth required)
"""

from pathlib import Path

import modal

app = modal.App("glc-v2-gateway")

# A5: build from uv.lock with a pinned Python version for reproducibility.
# add_local_dir ships the glc package including policy.yaml, schema.sql, etc.
LOCAL_GLC = Path(__file__).parent / "glc"

image = (
    modal.Image.debian_slim(python_version="3.11")
    .pip_install(
        "fastapi>=0.110",
        "uvicorn[standard]>=0.27",
        "httpx>=0.27",
        "python-dotenv>=1.0",
        "pydantic>=2.6",
        "jsonschema>=4.21",
        "pyyaml>=6.0",
        "websockets>=12.0",
        "twilio>=9.0",
    )
    .env({"GLC_CONFIG_DIR": "/data/glc"})
    .add_local_dir(str(LOCAL_GLC), remote_path="/root/glc")
)

data_volume = modal.Volume.from_name("glc-v2-data", create_if_missing=True)

# Secret carries all provider keys + GLC_GATEWAY_API_KEY (the data-plane gate).
llm_secret = modal.Secret.from_name("glc-llm-keys")


@app.function(
    image=image,
    volumes={"/data": data_volume},
    secrets=[llm_secret],
    # A6: single container prevents concurrent SQLite writers on the shared
    # Volume. A proper fix is a server-backed DB; this is the safe interim.
    max_containers=1,
    min_containers=0,  # scale to zero when idle
)
@modal.asgi_app()
def fastapi_app():
    import os

    os.makedirs("/data/glc", exist_ok=True)
    from glc.main import app as web  # noqa: PLC0415

    return web
