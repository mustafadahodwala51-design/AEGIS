"""Run AEGIS database migrations and seed baseline policy + synthetic scenarios."""

from __future__ import annotations

import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[3]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database.session import check_db_connected, get_database_dialect, init_aegis_db  # noqa: E402


def main() -> None:
    init_aegis_db()
    ok = check_db_connected()
    dialect = get_database_dialect()
    print(f"AEGIS migrations complete | dialect={dialect} | connected={ok}")
    if not ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
