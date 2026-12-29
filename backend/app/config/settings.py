"""Centralized configuration and path resolution for the AEGIS backend."""

from __future__ import annotations

import os
import re
from pathlib import Path

from dotenv import load_dotenv

BACKEND_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(BACKEND_ROOT / ".env")
DATA_DIR = Path(os.getenv("AEGIS_DATA_DIR", str(BACKEND_ROOT / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)


def normalize_db_url(url: str) -> str:
    if url.startswith("postgres://"):
        return url.replace("postgres://", "postgresql+psycopg://", 1)
    if url.startswith("postgresql://"):
        return url.replace("postgresql://", "postgresql+psycopg://", 1)
    return url


def resolve_database_url() -> str:
    explicit = os.getenv("AEGIS_DATABASE_URL", "").strip()
    if explicit:
        return normalize_db_url(explicit)
    shared = os.getenv("DATABASE_URL", "").strip()
    if shared and (shared.startswith("postgresql") or shared.startswith("postgres://")):
        return normalize_db_url(shared)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{(DATA_DIR / 'aegis.db').as_posix()}"


def resolve_cors_origins() -> list[str]:
    origins = [
        "http://localhost:5174",
        "http://127.0.0.1:5174",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5050",
        "http://127.0.0.1:5050",
        "http://localhost:8080",
        "http://127.0.0.1:8080",
    ]
    extra = os.getenv("CORS_ALLOW_ORIGIN", "").strip()
    if extra:
        for item in re.split(r"[;,]", extra):
            cleaned = item.strip()
            if cleaned and cleaned not in origins:
                origins.append(cleaned)
    return origins


def get_llm_config() -> tuple[str, str, str]:
    api_key = os.getenv("AEGIS_LLM_API_KEY", "").strip()
    base_url = os.getenv("AEGIS_LLM_BASE_URL", "https://api.openai.com/v1").strip().rstrip("/")
    model = os.getenv("AEGIS_LLM_MODEL", "gpt-4o-mini").strip() or "gpt-4o-mini"
    return api_key, base_url, model


def get_operator_token() -> str:
    return os.getenv("AEGIS_OPERATOR_TOKEN", "").strip()


def is_live_llm_configured() -> bool:
    return bool(os.getenv("AEGIS_LLM_API_KEY", "").strip())
