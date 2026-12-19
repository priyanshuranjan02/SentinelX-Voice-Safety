"""Trusted risk-model registration and approval commands; no public API route."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from src.db.admin_sessions import (
    AdministrativeDatabaseConfigurationError,
    risk_admin_session_factory,
)
from src.risk.service import record_model_event, register_model_version


def _add_model_identity(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--scope", choices=("platform", "tenant"), required=True)
    parser.add_argument("--scope-id", required=True)
    parser.add_argument("--model-id", required=True)
    parser.add_argument("--model-version", type=int, required=True)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Trusted SentinelX risk-model administration")
    commands = parser.add_subparsers(dest="command", required=True)

    register = commands.add_parser("register-version", help="register an immutable model version")
    _add_model_identity(register)
    register.add_argument("--scoring-contract-version", type=int, required=True)
    register.add_argument("--definition-json", type=Path, required=True,
                          help="path to the model definition JSON object")

    for command_name in ("approve", "revoke"):
        command = commands.add_parser(command_name, help=f"append a model {command_name} event")
        _add_model_identity(command)
        command.add_argument("--actor-id", required=True)
        command.add_argument("--approval-reference", required=True)
    return parser


def main() -> None:
    parser = _parser()
    args = parser.parse_args()
    engine = None
    try:
        engine, sessions = risk_admin_session_factory()
        with sessions.begin() as db:
            if args.command == "register-version":
                definition = json.loads(args.definition_json.read_text())
                result = register_model_version(
                    db,
                    model_scope=args.scope,
                    model_scope_id=args.scope_id,
                    model_id=args.model_id,
                    model_version=args.model_version,
                    scoring_contract_version=args.scoring_contract_version,
                    definition=definition,
                )
                output = (
                    f"Registered risk model {result.model_id} version "
                    f"{result.model_version} ({result.definition_fingerprint})"
                )
            else:
                result = record_model_event(
                    db,
                    model_scope=args.scope,
                    model_scope_id=args.scope_id,
                    model_id=args.model_id,
                    model_version=args.model_version,
                    event_type="approved" if args.command == "approve" else "revoked",
                    actor_id=args.actor_id,
                    approval_reference=args.approval_reference,
                )
                output = (
                    f"Recorded risk model {args.command} event "
                    f"{result.event_sequence} for {result.model_id} version {result.model_version}"
                )
        print(output)
    except AdministrativeDatabaseConfigurationError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(2) from exc
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        print("Risk-model administration command failed; no changes were committed.", file=sys.stderr)
        raise SystemExit(2) from None
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    main()
