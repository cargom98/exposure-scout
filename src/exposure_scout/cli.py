"""Command-line interface for exposure-scout."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from pathlib import Path

import boto3

from exposure_scout import __version__
from exposure_scout.aws import (
    Account,
    base_session,
    caller_identity,
    list_organization_accounts,
    parse_account_ids,
)
from exposure_scout.collectors import ALL_COLLECTORS
from exposure_scout.confirm import WARNING, ConfirmOptions
from exposure_scout.models import SEVERITIES, ScanResult
from exposure_scout.outputs import EXTENSIONS, FORMATS, render
from exposure_scout.ownership import DEFAULT_TAG_KEYS
from exposure_scout.scanner import ScanConfig, scan
from exposure_scout.sso import (
    SSOError,
    get_account_session,
    list_sso_accounts,
    load_access_token,
    load_sso_settings,
    sso_client,
)

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_SCAN_ERRORS = 3

SERVICE_NAMES = sorted({c.name for c in ALL_COLLECTORS})


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="exposure-scout",
        description=(
            "Inventory internet-facing endpoints across AWS accounts, attribute ownership, "
            "and optionally confirm reachability with non-intrusive probes."
        ),
    )
    p.add_argument("--version", action="version", version=f"exposure-scout {__version__}")
    src = p.add_argument_group("accounts")
    src.add_argument(
        "--organization",
        action="store_true",
        help="discover accounts with AWS Organizations ListAccounts (management or delegated admin)",
    )
    src.add_argument(
        "--accounts",
        nargs="+",
        metavar="ID[=NAME]",
        help="explicit account IDs, comma or space separated; optionally ID=name",
    )
    src.add_argument("--accounts-file", help="file with one account ID (optionally ID=name) per line")
    src.add_argument("--profile", help="AWS profile for the caller credentials")
    src.add_argument("--caller-region", default="us-east-1", help="region for STS/Organizations calls")
    src.add_argument(
        "--role-name",
        default=None,
        help="read-only role to assume in each account (name or ARN; default: ExposureAuditRole)",
    )
    src.add_argument("--external-id", help="external ID for AssumeRole (optional)")
    src.add_argument(
        "--sso",
        action="store_true",
        help=(
            "IAM Identity Center mode: use the cached SSO login to list accounts and get "
            "credentials for --sso-role-name in each account (no cross-account role needed)"
        ),
    )
    src.add_argument(
        "--sso-role-name",
        default="ExposureScanner",
        help="permission set name to use with --sso (default: ExposureScanner)",
    )
    src.add_argument(
        "--sso-region",
        help="IAM Identity Center region for --sso (default: the profile's sso_region)",
    )
    src.add_argument(
        "--no-assume-role",
        action="store_true",
        help="use the caller credentials directly (single account)",
    )
    p.add_argument(
        "--regions",
        nargs="+",
        metavar="REGION",
        help="regions to scan (default: all regions enabled in each account)",
    )
    p.add_argument(
        "--services",
        nargs="+",
        choices=SERVICE_NAMES,
        metavar="SERVICE",
        help=f"limit collectors to these services: {', '.join(SERVICE_NAMES)}",
    )
    p.add_argument(
        "--tag-keys",
        nargs="+",
        default=list(DEFAULT_TAG_KEYS),
        help="tag keys treated as ownership (default: app service owner team environment)",
    )
    p.add_argument("--workers", type=int, default=8, help="concurrent collector jobs (default 8)")

    c = p.add_argument_group("confirmation (opt-in)")
    c.add_argument(
        "--confirm",
        action="store_true",
        help="probe discovered endpoints (DNS, TCP, TLS, HTTP HEAD/GET /). Authorized targets only.",
    )
    c.add_argument("--confirm-timeout", type=float, default=5.0, help="probe timeout seconds (default 5)")
    c.add_argument("--confirm-rate", type=float, default=10.0, help="max probe steps per second (default 10)")
    c.add_argument("--confirm-workers", type=int, default=10, help="concurrent findings probed (default 10)")

    o = p.add_argument_group("output")
    o.add_argument(
        "--format",
        nargs="+",
        choices=FORMATS,
        default=["markdown"],
        help="output formats (default: markdown)",
    )
    o.add_argument("--output", help="write a single format to this file instead of stdout")
    o.add_argument(
        "--output-dir",
        help="write each format to this directory as exposure-scout.<ext>",
    )
    o.add_argument(
        "--fail-on",
        choices=[*SEVERITIES, "none"],
        default="none",
        help="exit 1 if any finding has this severity or higher (default: none)",
    )
    o.add_argument(
        "--fail-on-errors",
        action="store_true",
        help="exit 3 if any account, region or service scan error was recorded",
    )
    o.add_argument("--quiet", action="store_true", help="suppress progress messages on stderr")
    return p


def _accounts(args: argparse.Namespace, session: object) -> list:
    accounts = []
    if args.organization:
        accounts.extend(list_organization_accounts(session))  # type: ignore[arg-type]
    values = list(args.accounts or [])
    if args.accounts_file:
        values.extend(
            line.split("#", 1)[0] for line in Path(args.accounts_file).read_text(encoding="utf-8").splitlines()
        )
    if values:
        accounts.extend(parse_account_ids(values))
    if not accounts and not args.organization:
        ident = caller_identity(session)  # type: ignore[arg-type]
        accounts.append(parse_account_ids([ident["account_id"]])[0])
    seen: dict[str, object] = {}
    for a in accounts:
        if a.account_id not in seen or (not seen[a.account_id].name and a.name):  # type: ignore[attr-defined]
            seen[a.account_id] = a
    return list(seen.values())


def exit_code(result: ScanResult, fail_on: str, fail_on_errors: bool) -> int:
    if fail_on_errors and result.errors:
        return EXIT_SCAN_ERRORS
    if fail_on != "none":
        limit = SEVERITIES.index(fail_on)
        if any(SEVERITIES.index(f.severity) <= limit for f in result.findings):
            return EXIT_FINDINGS
    return EXIT_OK


def validate_sso_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.sso:
        conflicts = []
        if args.organization:
            conflicts.append("--organization")
        if args.role_name is not None:
            conflicts.append("--role-name")
        if args.external_id:
            conflicts.append("--external-id")
        if args.no_assume_role:
            conflicts.append("--no-assume-role")
        if conflicts:
            parser.error("--sso cannot be combined with " + ", ".join(conflicts))
    elif args.sso_region or args.sso_role_name != "ExposureScanner":
        parser.error("--sso-region and --sso-role-name require --sso")


def _sso_accounts(
    args: argparse.Namespace, session: boto3.Session
) -> tuple[list[Account], Callable[[Account], boto3.Session], list[str]]:
    """Resolve accounts and a session factory for --sso."""
    settings = load_sso_settings(session, args.profile, args.sso_region)
    token = load_access_token(session, settings)
    client = sso_client(settings.sso_region)
    listed = list_sso_accounts(client, token, settings.profile)
    names = {a.account_id: a.name for a in listed}

    values = list(args.accounts or [])
    if args.accounts_file:
        values.extend(
            line.split("#", 1)[0] for line in Path(args.accounts_file).read_text(encoding="utf-8").splitlines()
        )
    notes: list[str] = []
    if values:
        accounts = []
        seen: set[str] = set()
        for a in parse_account_ids(values):
            if a.account_id in seen:
                continue
            seen.add(a.account_id)
            accounts.append(Account(a.account_id, a.name or names.get(a.account_id, "")))
    else:
        accounts = listed

    def factory(account: Account) -> boto3.Session:
        return get_account_session(client, token, account.account_id, args.sso_role_name, settings.profile)

    return accounts, factory, notes


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    validate_sso_args(parser, args)
    if args.output and len(args.format) > 1:
        parser.error("--output supports a single --format; use --output-dir for several")
    if args.workers < 1:
        parser.error("--workers must be >= 1")

    def log(msg: str) -> None:
        if not args.quiet:
            print(msg, file=sys.stderr)

    if args.confirm:
        log(WARNING)

    session = base_session(args.profile, args.caller_region)
    sso_factory = None
    try:
        if args.sso:
            accounts, sso_factory, _ = _sso_accounts(args, session)
        else:
            accounts = _accounts(args, session)
    except SSOError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except Exception as exc:  # noqa: BLE001
        print(f"error: could not determine accounts: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if not accounts:
        print("error: no accounts to scan", file=sys.stderr)
        return EXIT_USAGE

    regions = None
    if args.regions:
        regions = [r for chunk in args.regions for r in chunk.split(",") if r]

    cfg = ScanConfig(
        accounts=accounts,
        regions=regions,
        role_name=args.role_name or "ExposureAuditRole",
        external_id=args.external_id,
        assume=not args.no_assume_role,
        services=args.services,
        tag_keys=tuple(args.tag_keys),
        workers=args.workers,
        confirm=args.confirm,
        confirm_options=ConfirmOptions(
            timeout=args.confirm_timeout, rate=args.confirm_rate, workers=args.confirm_workers
        ),
    )
    log(f"exposure-scout {__version__}: scanning {len(accounts)} account(s)")
    if sso_factory is not None:
        cfg.session_factory = sso_factory
        cfg.name_lookup = False
    try:
        result = scan(session, cfg)
    except SSOError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    if args.output_dir:
        out = Path(args.output_dir)
        out.mkdir(parents=True, exist_ok=True)
        for fmt in args.format:
            (out / f"exposure-scout.{EXTENSIONS[fmt]}").write_text(render(result, fmt), encoding="utf-8")
    elif args.output:
        Path(args.output).write_text(render(result, args.format[0]), encoding="utf-8")
    else:
        for fmt in args.format:
            sys.stdout.write(render(result, fmt))

    log(f"findings: {len(result.findings)}, errors: {len(result.errors)}")
    return exit_code(result, args.fail_on, args.fail_on_errors)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
