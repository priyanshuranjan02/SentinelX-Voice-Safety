"""Trusted policy-registry administration commands.

This module is intentionally not mounted as an API router. Administrative writes
use ``POLICY_ADMIN_DATABASE_URL`` and commit one registry operation at a time.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from pydantic import ValidationError

from src.db.admin_sessions import (
    AdministrativeDatabaseConfigurationError,
    policy_admin_session_factory,
)
from src.policies.registry import (
    PolicyRegistryError,
    activate_policy_version,
    create_policy_draft,
    retire_policy_version,
)
from src.schemas.policies import PolicyDraft


def _aware_datetime(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("timestamp must be ISO-8601") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise argparse.ArgumentTypeError("timestamp must include a timezone")
    return parsed


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Trusted SentinelX policy administration")
    commands = parser.add_subparsers(dest="command", required=True)

    draft = commands.add_parser("create-draft", help="create the next draft version")
    draft.add_argument("--tenant-id", required=True)
    draft.add_argument("--owner-id", required=True)
    draft.add_argument("--draft-json", type=Path, required=True,
                       help="path to a JSON PolicyDraft object")

    activate = commands.add_parser("activate", help="approve and activate a draft version")
    activate.add_argument("--tenant-id", required=True)
    activate.add_argument("--policy-id", required=True)
    activate.add_argument("--version", type=int, required=True)
    activate.add_argument("--approved-by", required=True)
    activate.add_argument("--approval-reference", required=True)
    activate.add_argument("--approved-at", type=_aware_datetime, required=True)
    activate.add_argument("--effective-at", type=_aware_datetime)

    retire = commands.add_parser("retire", help="retire the active policy version")
    retire.add_argument("--tenant-id", required=True)
    retire.add_argument("--policy-id", required=True)
    retire.add_argument("--version", type=int, required=True)
    return parser


def main() -> None:
    parser = _parser()
    args = parser.parse_args()
    engine = None
    try:
        engine, sessions = policy_admin_session_factory()
        with sessions.begin() as db:
            if args.command == "create-draft":
                draft = PolicyDraft.model_validate_json(args.draft_json.read_text())
                result = create_policy_draft(
                    db, tenant_id=args.tenant_id, owner_id=args.owner_id, draft=draft
                )
            elif args.command == "activate":
                result = activate_policy_version(
                    db,
                    tenant_id=args.tenant_id,
                    policy_id=args.policy_id,
                    version=args.version,
                    approved_by=args.approved_by,
                    approval_reference=args.approval_reference,
                    approved_at=args.approved_at,
                    effective_at=args.effective_at,
                )
            else:
                result = retire_policy_version(
                    db, tenant_id=args.tenant_id, policy_id=args.policy_id, version=args.version
                )
        print(f"Policy {result.policy_id} version {result.version}: {result.status.value}")
    except AdministrativeDatabaseConfigurationError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(2) from exc
    except (OSError, json.JSONDecodeError, ValidationError, PolicyRegistryError, ValueError):
        print("Policy administration command failed; no policy changes were committed.", file=sys.stderr)
        raise SystemExit(2) from None
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    main()
