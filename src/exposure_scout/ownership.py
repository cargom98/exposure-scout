"""Attach ownership metadata (tags + account) to findings."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

DEFAULT_TAG_KEYS: tuple[str, ...] = ("app", "service", "owner", "team", "environment")


def normalize_tags(
    raw: Iterable[Mapping[str, str]] | Mapping[str, str] | None,
) -> dict[str, str]:
    """Turn AWS tag lists (dicts with Key/Value) or plain dicts into a plain dict."""
    if raw is None:
        return {}
    if isinstance(raw, Mapping):
        return {str(k): str(v) for k, v in raw.items()}
    tags: dict[str, str] = {}
    for item in raw:
        key = item.get("Key")
        if key is not None:
            tags[str(key)] = str(item.get("Value", ""))
    return tags


def ownership(
    tags: Mapping[str, str],
    account_id: str,
    account_name: str,
    keys: Iterable[str] = DEFAULT_TAG_KEYS,
) -> dict[str, str]:
    """Configured ownership tags (case-insensitive key match) plus account id and name."""
    lower = {k.lower(): v for k, v in tags.items()}
    owner: dict[str, str] = {"account_id": account_id, "account_name": account_name}
    for key in keys:
        if key.lower() in lower:
            owner[key] = lower[key.lower()]
    return owner
