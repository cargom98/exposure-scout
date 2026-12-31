"""S3 buckets that are public by policy or ACL and not blocked by Block Public Access."""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

from exposure_scout.collectors.base import CollectContext, Collector, safe_tags, target
from exposure_scout.models import Finding

PUBLIC_ACL_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}
PAB_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def _pab(getter: Any) -> dict[str, bool] | None:
    try:
        cfg = getter()["PublicAccessBlockConfiguration"]
        return {k: bool(cfg.get(k)) for k in PAB_KEYS}
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchPublicAccessBlockConfiguration":
            return {k: False for k in PAB_KEYS}
        raise


def effective_pab(account: dict[str, bool] | None, bucket: dict[str, bool] | None) -> dict[str, bool]:
    account = account or {k: False for k in PAB_KEYS}
    bucket = bucket or {k: False for k in PAB_KEYS}
    return {k: bool(account.get(k) or bucket.get(k)) for k in PAB_KEYS}


def is_public(policy_public: bool, acl_public: bool, pab: dict[str, bool]) -> tuple[bool, list[str]]:
    """Public if a public policy is not restricted, or a public ACL is not ignored."""
    reasons: list[str] = []
    if policy_public and not pab["RestrictPublicBuckets"]:
        reasons.append("bucket policy grants public access")
    if acl_public and not pab["IgnorePublicAcls"]:
        reasons.append("bucket ACL grants public access")
    return bool(reasons), reasons


class S3Collector(Collector):
    name = "s3"
    scope = "global"
    inventory_categories = ("s3",)

    def collect(self, ctx: CollectContext) -> list[Finding]:
        s3 = ctx.client("s3", "us-east-1")
        try:
            buckets = s3.list_buckets().get("Buckets", [])
        except Exception as exc:  # noqa: BLE001
            ctx.record_error(self.name, "s3:ListAllMyBuckets", exc)
            ctx.inventory.incomplete.add("s3")
            return []
        account_pab: dict[str, bool] | None
        try:
            s3control = ctx.client("s3control", "us-east-1")
            account_pab = _pab(lambda: s3control.get_public_access_block(AccountId=ctx.account_id))
        except Exception as exc:  # noqa: BLE001
            ctx.record_error(self.name, "s3:GetAccountPublicAccessBlock", exc)
            account_pab = None
        findings: list[Finding] = []
        for b in buckets:
            name = b["Name"]
            ctx.inventory.buckets.add(name.lower())
            bucket_region = b.get("BucketRegion") or self._region(ctx, s3, name)
            label = f"s3:{name} ({ctx.account_id})"
            ctx.inventory.dns_names[f"{name}.s3.amazonaws.com".lower()] = label
            if bucket_region:
                ctx.inventory.dns_names[f"{name}.s3.{bucket_region}.amazonaws.com".lower()] = label
                ctx.inventory.dns_names[f"{name}.s3-{bucket_region}.amazonaws.com".lower()] = label

            policy_public = False
            try:
                policy_public = bool(s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"].get("IsPublic"))
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") != "NoSuchBucketPolicy":
                    ctx.record_error(self.name, f"s3:GetBucketPolicyStatus:{name}", exc)
            except Exception as exc:  # noqa: BLE001
                ctx.record_error(self.name, f"s3:GetBucketPolicyStatus:{name}", exc)

            acl_public = False
            acl_grants: list[str] = []
            try:
                for grant in s3.get_bucket_acl(Bucket=name).get("Grants", []):
                    uri = (grant.get("Grantee") or {}).get("URI", "")
                    if uri in PUBLIC_ACL_URIS:
                        acl_public = True
                        acl_grants.append(f"{uri.rsplit('/', 1)[-1]}:{grant.get('Permission')}")
            except Exception as exc:  # noqa: BLE001
                ctx.record_error(self.name, f"s3:GetBucketAcl:{name}", exc)

            try:
                bucket_pab = _pab(lambda n=name: s3.get_public_access_block(Bucket=n))
            except Exception as exc:  # noqa: BLE001
                ctx.record_error(self.name, f"s3:GetBucketPublicAccessBlock:{name}", exc)
                bucket_pab = None

            website = False
            try:
                s3.get_bucket_website(Bucket=name)
                website = True
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") != "NoSuchWebsiteConfiguration":
                    ctx.record_error(self.name, f"s3:GetBucketWebsite:{name}", exc)
            except Exception as exc:  # noqa: BLE001
                ctx.record_error(self.name, f"s3:GetBucketWebsite:{name}", exc)

            pab = effective_pab(account_pab, bucket_pab)
            public, reasons = is_public(policy_public, acl_public, pab)
            if not public:
                continue
            tags = safe_tags(
                ctx,
                self.name,
                f"s3:GetBucketTagging:{name}",
                lambda n=name: _bucket_tags(s3, n),
            )
            host = (
                f"{name}.s3-website-{bucket_region}.amazonaws.com"
                if website and bucket_region
                else f"{name}.s3.{bucket_region or 'us-east-1'}.amazonaws.com"
            )
            ports = [80] if website else [443]
            findings.append(
                ctx.finding(
                    region=bucket_region or "global",
                    service="s3",
                    resource_type="bucket",
                    resource_id=name,
                    arn=f"arn:aws:s3:::{name}",
                    targets=[target(host, ports, [] if website else [443], [80] if website else [])],
                    exposure="public S3 bucket: " + "; ".join(reasons),
                    tags=tags,
                    details={
                        "policy_is_public": policy_public,
                        "acl_is_public": acl_public,
                        "acl_public_grants": acl_grants,
                        "bucket_public_access_block": bucket_pab,
                        "account_public_access_block": account_pab,
                        "effective_public_access_block": pab,
                        "website_hosting": website,
                        "bucket_region": bucket_region,
                    },
                )
            )
        return findings

    @staticmethod
    def _region(ctx: CollectContext, s3: Any, name: str) -> str:
        try:
            loc = s3.get_bucket_location(Bucket=name).get("LocationConstraint")
            return loc or "us-east-1"
        except Exception as exc:  # noqa: BLE001
            ctx.record_error("s3", f"s3:GetBucketLocation:{name}", exc)
            return ""


def _bucket_tags(s3: Any, name: str) -> list[dict[str, str]]:
    try:
        return list(s3.get_bucket_tagging(Bucket=name).get("TagSet", []))
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchTagSet":
            return []
        raise
