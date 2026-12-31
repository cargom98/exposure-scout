"""IAM Identity Center (SSO) mode: discover accounts and get per-account credentials.

Uses the SSO access token cached by `aws sso login`. Token lookup goes through
botocore: the SSO token provider for profiles that reference an `sso-session`,
and botocore's SSO token loader for legacy SSO profiles.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from exposure_scout.aws import RETRY_CONFIG, Account, error_code, error_message

LOGIN_HINT = "run `aws sso login --profile {profile}` and try again"


class SSOError(Exception):
    """A fatal SSO problem (missing config, missing or expired token)."""


class SSOAccountError(Exception):
    """A single account could not be accessed through the permission set."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class SSOSettings:
    profile: str
    start_url: str
    sso_region: str
    session_name: str | None  # None for legacy SSO profiles


def load_sso_settings(session: boto3.Session, profile: str | None, sso_region: str | None = None) -> SSOSettings:
    bc = session._session  # botocore session
    name = profile or bc.get_config_variable("profile") or "default"
    full = bc.full_config
    prof = full.get("profiles", {}).get(name)
    if prof is None:
        raise SSOError(f"AWS profile {name!r} was not found in the AWS config file")
    session_name = prof.get("sso_session")
    if session_name:
        sso_sessions = full.get("sso_sessions", {})
        if session_name not in sso_sessions:
            raise SSOError(f"profile {name!r} references sso-session {session_name!r}, which is not defined")
        cfg = sso_sessions[session_name]
    else:
        cfg = prof
    start_url = cfg.get("sso_start_url")
    region = sso_region or cfg.get("sso_region")
    if not start_url or not cfg.get("sso_region"):
        raise SSOError(
            f"profile {name!r} is not an IAM Identity Center profile: it has no sso_session "
            "reference and no sso_start_url/sso_region. See docs/setup-sso.md"
        )
    if not region:
        raise SSOError(f"no SSO region configured for profile {name!r}; pass --sso-region")
    return SSOSettings(name, start_url, region, session_name)


def token_cache_dir() -> str:
    return os.path.expanduser(os.path.join("~", ".aws", "sso", "cache"))


def _expired(expires_at: Any) -> bool:
    import dateutil.parser

    exp = expires_at if isinstance(expires_at, datetime) else dateutil.parser.parse(str(expires_at))
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    return exp <= datetime.now(timezone.utc)


def load_access_token(session: boto3.Session, settings: SSOSettings) -> str:
    """Return the cached SSO access token, or raise SSOError with a login hint."""
    from botocore.exceptions import SSOTokenLoadError, TokenRetrievalError
    from botocore.tokens import SSOTokenProvider
    from botocore.utils import JSONFileCache, SSOTokenLoader

    hint = LOGIN_HINT.format(profile=settings.profile)
    try:
        if settings.session_name:
            provider = SSOTokenProvider(session._session, profile_name=settings.profile)
            token = provider.load_token()
            if token is None:
                raise SSOError(f"profile {settings.profile!r} is not configured for SSO; {hint}")
            frozen = token.get_frozen_token()
            if _expired(frozen.expiration):
                raise SSOError(f"the IAM Identity Center access token has expired; {hint}")
            return str(frozen.token)
        cache_dir = token_cache_dir()
        loader = SSOTokenLoader(cache=JSONFileCache(cache_dir))
        data = loader(settings.start_url)
        if _expired(data["expiresAt"]):
            raise SSOError(f"the IAM Identity Center access token has expired; {hint}")
        return str(data["accessToken"])
    except SSOError:
        raise
    except (SSOTokenLoadError, TokenRetrievalError) as exc:
        raise SSOError(
            f"no usable IAM Identity Center access token for profile {settings.profile!r} ({exc}); {hint}"
        ) from exc


def sso_client(region: str) -> Any:
    cfg = RETRY_CONFIG.merge(Config(signature_version="unsigned"))
    return boto3.client("sso", region_name=region, config=cfg)


def _unauthorized(profile: str) -> str:
    return "the IAM Identity Center access token was rejected (expired or invalid); " + LOGIN_HINT.format(
        profile=profile
    )


def list_sso_accounts(client: Any, token: str, profile: str) -> list[Account]:
    accounts: list[Account] = []
    kwargs: dict[str, Any] = {"accessToken": token, "maxResults": 100}
    try:
        while True:
            resp = client.list_accounts(**kwargs)
            for item in resp.get("accountList", []):
                accounts.append(Account(item["accountId"], item.get("accountName", "")))
            nxt = resp.get("nextToken")
            if not nxt:
                break
            kwargs["nextToken"] = nxt
    except ClientError as exc:
        code = error_code(exc)
        if code == "UnauthorizedException":
            raise SSOError(_unauthorized(profile)) from exc
        raise SSOError(f"sso:ListAccounts failed: {code}: {error_message(exc)}") from exc
    except BotoCoreError as exc:
        raise SSOError(f"sso:ListAccounts failed: {exc}") from exc
    return accounts


NOT_ASSIGNED_CODES = {"ForbiddenException", "ResourceNotFoundException"}


def get_account_session(
    client: Any,
    token: str,
    account_id: str,
    role_name: str,
    profile: str,
    region: str | None = None,
) -> boto3.Session:
    try:
        creds = client.get_role_credentials(roleName=role_name, accountId=account_id, accessToken=token)[
            "roleCredentials"
        ]
    except ClientError as exc:
        code = error_code(exc)
        if code == "UnauthorizedException":
            raise SSOError(_unauthorized(profile)) from exc
        if code in NOT_ASSIGNED_CODES:
            raise SSOAccountError(
                "PermissionSetNotAssigned",
                f"permission set {role_name!r} not assigned to this user in account "
                f"{account_id} ({code}: {error_message(exc)})",
            ) from exc
        raise SSOAccountError(code, f"sso:GetRoleCredentials: {error_message(exc)}") from exc
    except BotoCoreError as exc:
        raise SSOAccountError(type(exc).__name__, f"sso:GetRoleCredentials: {exc}") from exc
    return boto3.Session(
        aws_access_key_id=creds["accessKeyId"],
        aws_secret_access_key=creds["secretAccessKey"],
        aws_session_token=creds["sessionToken"],
        region_name=region or "us-east-1",
    )
