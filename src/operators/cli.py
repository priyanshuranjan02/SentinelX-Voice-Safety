"""Trusted out-of-band operator membership administration CLI."""

from __future__ import annotations

import argparse
import sys

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from src.core.config import settings
from src.operators.provisioning import (
    ALLOWED_ROLES,
    provision_operator_membership,
    revoke_operator_membership,
    revoke_operator_role,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Provision SentinelX operator access")
    commands = parser.add_subparsers(dest="command", required=True)
    grant = commands.add_parser("grant-membership", help="create membership and explicit roles")
    revoke = commands.add_parser("revoke-membership", help="soft-revoke membership and all roles")
    revoke_role = commands.add_parser("revoke-role", help="soft-revoke one explicit role grant")

    for command in (grant, revoke, revoke_role):
        command.add_argument("--tenant-id", required=True)
        command.add_argument("--issuer", required=True)
        command.add_argument("--subject", required=True)
        command.add_argument("--actor-label", required=True)
        command.add_argument("--change-reference", required=True)
    grant.add_argument("--role", action="append", choices=sorted(ALLOWED_ROLES), required=True)
    revoke_role.add_argument("--role", choices=sorted(ALLOWED_ROLES), required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    configured_url = settings.operator_provisioning_database_url
    if configured_url is None:
        print(
            "OPERATOR_PROVISIONING_DATABASE_URL is required; operator provisioning is disabled",
            file=sys.stderr,
        )
        return 2

    engine = create_engine(
        configured_url.get_secret_value(),
        pool_pre_ping=True,
        connect_args={"connect_timeout": 5},
    )
    sessions = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    try:
        with sessions.begin() as db:
            common = {
                "tenant_id": args.tenant_id,
                "issuer": args.issuer,
                "subject": args.subject,
                "actor_label": args.actor_label,
                "change_reference": args.change_reference,
            }
            if args.command == "grant-membership":
                operator_id, created, roles = provision_operator_membership(
                    db, **common, roles=set(args.role)
                )
                print(f"operator_id={operator_id} membership_created={str(created).lower()} roles={','.join(roles)}")
            elif args.command == "revoke-membership":
                revoked = revoke_operator_membership(db, **common)
                print(f"membership_revoked={str(revoked).lower()}")
            else:
                revoked = revoke_operator_role(db, **common, role=args.role)
                print(f"role_revoked={str(revoked).lower()} role={args.role}")
    except Exception as exc:
        print(f"operator provisioning failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
