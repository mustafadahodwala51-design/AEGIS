"""FastAPI application entrypoint for AEGIS backed by AgentShield Core."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.agents.demo_seed import ensure_demo_showcase_data
from app.api.router import get_health as get_aegis_health
from app.api.router import router as aegis_router
from app.config.settings import resolve_cors_origins
from app.database.session import init_aegis_db
from app.security.agentshield_bridge import get_agentshield_runtime


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    init_aegis_db()
    runtime = get_agentshield_runtime()
    if os.getenv("AEGIS_SEED_DEMO", "1").strip().lower() not in {"0", "false", "no"}:
        ensure_demo_showcase_data()
    try:
        yield
    finally:
        runtime.close()


app = FastAPI(
    title="AEGIS Runtime Security Engine (AgentShield Core)",
    description=(
        "Runtime security control plane for multi-tool AI agents against indirect "
        "prompt injection and unauthorized cross-tool data flows."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=resolve_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(aegis_router)


@app.get("/health", tags=["system"])
def root_health() -> dict[str, object]:
    return get_aegis_health().model_dump()
