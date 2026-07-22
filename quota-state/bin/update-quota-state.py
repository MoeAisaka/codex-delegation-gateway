#!/usr/bin/env python3
"""Refresh the bounded quota snapshot consumed by project-model-router.

The state file contains only bounded auth facts. Standard output is a smaller
health receipt and never includes auth material or the raw app-server payload.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path


HOME = Path.home()
DEFAULT_CHECKER = HOME / ".openclaw" / "workspace" / "scripts" / "check_codex_quota.py"
DEFAULT_STATE = HOME / ".openclaw" / "model-router" / "quota-state.json"
DEFAULT_OPENCLAW = Path(shutil.which("openclaw") or "/opt/homebrew/bin/openclaw")
CLAUDE_REQUIRED_LOGICAL_MODELS = (
    "anthropic/claude-sonnet-4-6",
    "anthropic/claude-opus-4-8",
)


def atomic_write(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(name, 0o600)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def remaining_exhausted(parsed: dict, prefix: str) -> bool:
    values = [parsed.get(f"{prefix}_5h_remaining_pct"), parsed.get(f"{prefix}_weekly_remaining_pct")]
    return any(isinstance(value, (int, float)) and value <= 0 for value in values)


def pool_snapshot(parsed: dict, prefix: str, *, reached_type: str | None = None) -> dict:
    exhausted = remaining_exhausted(parsed, prefix) or bool(reached_type)
    return {
        "exhausted": exhausted,
        "remaining5hPercent": parsed.get(f"{prefix}_5h_remaining_pct"),
        "remainingWeeklyPercent": parsed.get(f"{prefix}_weekly_remaining_pct"),
        "resets5hAt": parsed.get(f"{prefix}_5h_resets_at"),
        "resetsWeeklyAt": parsed.get(f"{prefix}_weekly_resets_at"),
        "reachedType": reached_type,
    }


def catalog_attests_refreshable(catalog: dict, required_models: tuple[str, ...]) -> bool:
    """Accept only a complete, bounded availability attestation for known logical models."""
    models = catalog.get("models") if isinstance(catalog, dict) else None
    if not isinstance(models, list):
        return False
    availability = {
        item.get("key"): item.get("available") is True
        for item in models
        if isinstance(item, dict) and isinstance(item.get("key"), str)
    }
    return bool(required_models) and all(availability.get(model) is True for model in required_models)


def provider_auth_snapshot(
    report: dict,
    provider: str,
    checked_at_ms: int,
    *,
    catalog: dict | None = None,
) -> dict:
    """Project official model status into a bounded, identity-free auth fact."""
    providers = (((report.get("auth") or {}).get("oauth") or {}).get("providers") or [])
    row = next((item for item in providers if isinstance(item, dict) and item.get("provider") == provider), None)
    status = row.get("status") if isinstance(row, dict) and isinstance(row.get("status"), str) else "missing"
    expires_at = row.get("expiresAt") if isinstance(row, dict) else None
    if not isinstance(expires_at, (int, float)):
        expires_at = None
    unexpired = expires_at is None or expires_at > checked_at_ms
    refreshable = provider == "claude-cli" and catalog_attests_refreshable(
        catalog or {}, CLAUDE_REQUIRED_LOGICAL_MODELS
    )
    if refreshable and status in {"expiring", "expired"}:
        status = "refreshable"
    usable = (status == "ok" and unexpired) or (status == "expiring" and unexpired) or status == "refreshable"
    return {
        "usable": usable,
        "status": status,
        "expiresAt": expires_at,
        "checkedAtMs": checked_at_ms,
    }


def read_provider_auth(openclaw: Path, checked_at_ms: int) -> dict:
    try:
        result = subprocess.run(
            [str(openclaw), "models", "status", "--json"],
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError("model_status_failed")
        report = json.loads(result.stdout)
        catalog_result = subprocess.run(
            [str(openclaw), "models", "list", "--json"],
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
        catalog = json.loads(catalog_result.stdout) if catalog_result.returncode == 0 else {}
        return provider_auth_snapshot(report, "claude-cli", checked_at_ms, catalog=catalog)
    except (OSError, RuntimeError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return {
            "usable": False,
            "status": "probe_error",
            "expiresAt": None,
            "checkedAtMs": checked_at_ms,
        }


def stdout_receipt(payload: dict) -> dict:
    """Return a fixed-shape health receipt with no provider or quota details."""
    return {
        "schemaVersion": payload.get("schemaVersion"),
        "healthy": payload.get("healthy") is True,
        "source": payload.get("source", "unavailable"),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--checker", type=Path, default=DEFAULT_CHECKER)
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE)
    parser.add_argument("--openclaw", type=Path, default=DEFAULT_OPENCLAW)
    args = parser.parse_args()

    checked_at = datetime.now().astimezone()
    checked_at_ms = int(checked_at.timestamp() * 1000)
    provider_auth = {"claude-cli": read_provider_auth(args.openclaw, checked_at_ms)}
    result = subprocess.run(
        [str(args.checker), "--method", "app-server"],
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    if result.returncode != 0:
        payload = {
            "schemaVersion": 2,
            "checkedAt": checked_at.isoformat(timespec="seconds"),
            "checkedAtMs": checked_at_ms,
            "healthy": False,
            "error": "quota_probe_failed",
            "providerAuth": provider_auth,
        }
        atomic_write(args.state, payload)
        return 1

    report = json.loads(result.stdout)
    parsed = report.get("parsed") or {}
    reached_type = parsed.get("rate_limit_reached_type")
    payload = {
        "schemaVersion": 2,
        "checkedAt": checked_at.isoformat(timespec="seconds"),
        "checkedAtMs": checked_at_ms,
        "healthy": True,
        "source": "codex_app_server",
        "codex": pool_snapshot(parsed, "codex", reached_type=reached_type),
        "spark": pool_snapshot(parsed, "spark"),
        "providerAuth": provider_auth,
    }
    atomic_write(args.state, payload)
    print(json.dumps(stdout_receipt(payload), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
