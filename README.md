# exposure-scout

Inventory internet-facing endpoints across AWS accounts, attribute each one to an owner,
and optionally confirm whether it really answers from the scanner's network.

exposure-scout uses a read-only role or an IAM Identity Center permission set in each account, lists resources that are configured to
be reachable from the internet, maps public Route 53 records to those resources (including
dangling records), and writes JSON, CSV, Markdown and SARIF reports. Reachability checks are
off unless you pass `--confirm`.

> v0.1. Discovery has been tested against [moto](https://github.com/getmoto/moto) mocks only.
> It has not yet been run against a real AWS account.

## What it discovers

| Collector | Reported when | Details captured |
|---|---|---|
| `elb` | Application, Network, Gateway or Classic load balancer with scheme `internet-facing` | DNS name, listeners (port and protocol), security groups and which of their ingress rules allow 0.0.0.0/0 or ::/0 |
| `apigateway` | REST APIs whose endpoint type is not only `PRIVATE`; HTTP and WebSocket APIs | Default `execute-api` endpoint, endpoint types, whether the default endpoint is disabled |
| `cloudfront` | Every distribution | Domain name, aliases, origins, enabled state, web ACL id |
| `lambda` | Functions (and aliases, where `ListFunctionUrlConfigs` is available) with a function URL | URL, `AuthType`, flagged when `NONE` |
| `ec2` | Instances with a public IPv4 or IPv6 address; Elastic IPs not already shown on an instance; security groups with ingress from 0.0.0.0/0 or ::/0 | Addresses, attached security groups, world-open rules and ports, instances attached to each group |
| `rds` | DB instances, including Aurora members, with `PubliclyAccessible=true` | Endpoint, port, engine, cluster |
| `eks` | Clusters with public endpoint access (the AWS default) | `publicAccessCidrs`, whether open to 0.0.0.0/0 |
| `opensearch` | Domains not deployed in a VPC | Endpoints, engine version |
| `s3` | Buckets public by policy or ACL, unless Block Public Access (bucket or account) restricts the policy or ignores the ACL | Policy status, ACL grants, bucket and account Block Public Access, website hosting |
| `route53` | Public hosted zone A, AAAA and CNAME records, including aliases | Records mapped to discovered resources; dangling records whose ELB, CloudFront, S3 website, Elastic Beanstalk or IP target is not found in the scanned accounts |
| `elasticbeanstalk` | Nothing directly | Environment CNAMEs, used only so dangling-DNS checks know which environments exist |

Each finding carries the resource tags, the account ID and account name, and the ownership
tags whose keys match `--tag-keys` (default `app`, `service`, `owner`, `team`,
`environment`, matched case-insensitively).

## Install

Python 3.10 or later.

```bash
# from GitHub:
pip install git+https://github.com/cargom98/exposure-scout
# from a checkout:
pip install .
```

## Usage

Recommended quick setup with IAM Identity Center: see [docs/setup-sso.md](docs/setup-sso.md).

```bash
# IAM Identity Center: after `aws sso login --profile exposure-scout`
exposure-scout --sso --profile exposure-scout --output-dir reports --format markdown json

# All ACTIVE accounts in the organization (management or delegated admin credentials),
# all enabled regions, discovery only:
exposure-scout --profile exposure-scanner --organization --output-dir reports \
  --format markdown json csv sarif

# Explicit accounts, optionally with names:
exposure-scout --accounts 111122223333=prod,444455556666=dev --regions us-east-1 eu-west-1

# The current account only, without assuming a role:
exposure-scout --no-assume-role

# Opt-in reachability confirmation (see Safety):
exposure-scout --organization --confirm --confirm-rate 5 --confirm-timeout 5
```

Useful options:

| Option | Default | Purpose |
|---|---|---|
| `--organization` | off | Discover accounts with Organizations `ListAccounts` |
| `--accounts`, `--accounts-file` | caller account | Explicit account IDs, `ID` or `ID=name` |
| `--profile` | default credential chain | Caller profile, for example an IAM Identity Center profile |
| `--role-name` | `ExposureAuditRole` | Role assumed in each account; a name or an ARN, `{account_id}` placeholder allowed |
| `--external-id` | none | External ID for `AssumeRole` |
| `--no-assume-role` | off | Use caller credentials directly (single account) |
| `--sso` | off | IAM Identity Center mode: list accounts with `sso:ListAccounts` and get credentials for `--sso-role-name` in each |
| `--sso-role-name` | ExposureScanner | Permission set used with `--sso` |
| `--sso-region` | profile `sso_region` | IAM Identity Center region used with `--sso` |
| `--regions` | all enabled regions | Limit regions |
| `--services` | all collectors | Limit collectors |
| `--tag-keys` | app service owner team environment | Ownership tag keys |
| `--workers` | 8 | Concurrent collector jobs |
| `--confirm` | off | Probe discovered endpoints |
| `--format` | markdown | One or more of json, csv, markdown, sarif |
| `--output`, `--output-dir` | stdout | Write reports to files |
| `--fail-on` | none | Exit 1 if any finding is at or above this severity |
| `--fail-on-errors` | off | Exit 3 if any scan error was recorded |

Exit codes: `0` success, `1` findings at or above `--fail-on`, `2` usage or account
discovery error, `3` scan errors recorded and `--fail-on-errors` set. If both 1 and 3
apply, 3 is returned.

AWS API calls use botocore adaptive retries (up to 10 attempts). A failure in one account,
region or service is recorded in the report's error list and the scan continues. If an
account cannot be assumed, its inventory is treated as incomplete, so dangling-DNS results
that depend on it are marked unverified.

## Reachability confirmation

With `--confirm`, each target host and port gets:

1. DNS resolution (A and AAAA).
2. TCP connect.
3. A TLS handshake on ports where TLS is expected, recording TLS version, certificate subject, issuer, SANs and expiry.
4. HTTP `HEAD /`, falling back to `GET /` if HEAD returns 405 or 501, on HTTP or HTTPS ports. At most 1 KiB of the response is read. Redirects are not followed.

Classification per target:

| Status | Meaning |
|---|---|
| `confirmed-reachable` | At least one probed port accepted a TCP connection |
| `filtered` | No port opened and at least one timed out |
| `unreachable` | Every probed port refused the connection or returned an error |
| `unresolved` | The DNS name did not resolve |
| `skipped` | The finding has no host or IP (for example a security group) |

Limits: at most 10 ports per target, configurable timeout (default 5 s), global rate limit
(default 10 probe steps per second), configurable concurrency (default 10 findings).

Security groups and instances are probed only on ports exposure-scout can name: single-port
rules, plus well-known ports inside a range. A target with no known ports is probed on 443.

## Severity

See the rule table in [`src/exposure_scout/severity.py`](src/exposure_scout/severity.py). In short,
configuration sets a base severity, and confirmation lowers it by one level when filtered
and by two when unreachable or unresolved. Confirmed-reachable findings keep their base
severity. Dangling-DNS findings are never lowered by confirmation.

## IAM setup

**Recommended quick setup:** IAM Identity Center permission set `ExposureScanner` with the
AWS managed `SecurityAudit` policy, used with `--sso`. See [docs/setup-sso.md](docs/setup-sso.md).
SecurityAudit covers every collector action (checked against policy version v96, see
[`iam/securityaudit-comparison.md`](iam/securityaudit-comparison.md)).

**Zero-deploy quick test from the management account:** if you can sign in to the
management account and the member accounts still have the default admin role created with
the account, scan without deploying anything:

```bash
exposure-scout --profile management --organization --role-name OrganizationAccountAccessRole
# Control Tower organizations:
exposure-scout --profile management --organization --role-name AWSControlTowerExecution
```

> Warning: `OrganizationAccountAccessRole` and `AWSControlTowerExecution` are administrator
> roles. Use them only for one-off tests, and prefer a read-only role or permission set for
> regular scans. Accounts invited into the organization usually do not have these roles, so
> those accounts show up as assume-role errors.

Cross-account audit role:

The least-privilege policy is [`iam/exposure-audit-role-policy.json`](iam/exposure-audit-role-policy.json).
It contains only describe, list and get actions. `organizations:ListAccounts` is not part
of the audit role; the caller needs it, see the deployment guide.

- CloudFormation: [`deploy/cloudformation/exposure-audit-role.yaml`](deploy/cloudformation/exposure-audit-role.yaml)
- Terraform snippet for one account: [`deploy/terraform/exposure-audit-role.tf`](deploy/terraform/exposure-audit-role.tf)
- Org-wide deployment with IAM Identity Center: [`docs/deploy-identity-center.md`](docs/deploy-identity-center.md)

## Safety and authorization

- Discovery uses read-only AWS API calls.
- `--confirm` sends traffic to the discovered endpoints. Run it only against accounts and
  endpoints you own or are explicitly authorized to test. The CLI prints this warning when
  confirmation is enabled.
- Confirmation does not send payloads, attempt authentication, crawl links or follow redirects.
- Scanning many accounts generates API calls. Defaults are conservative, but watch for throttling.

## Limitations

- It reports configuration and, with `--confirm`, reachability from wherever the scanner runs.
  A different network vantage point can see different results.
- It does not trace private-to-public paths, such as private resources that reach the internet
  through NAT gateways, or traffic paths through transit gateways.
- It does not see third-party CDNs, DNS providers other than Route 53, or resources outside AWS.
- It does not evaluate application authentication or authorization, WAF rules, resource
  policies on API Gateway, Lambda or OpenSearch, or NACLs. A public endpoint can still reject
  anonymous requests.
- API Gateway custom domain names are not enumerated. REST APIs with the default endpoint
  disabled are still listed, marked as such.
- If `lambda:ListFunctionUrlConfigs` is unavailable, only function URLs on the unqualified
  function are checked, not URLs on aliases.
- Dangling-DNS checks only consider targets in the scanned accounts. An IP address that
  belongs to another AWS customer or a non-AWS host is reported as dangling, so review IP
  findings. Targets hosted in accounts outside the scan are also reported as dangling.
- Gateway Load Balancers are included only if their scheme is `internet-facing`.
- Security group findings are configuration findings; they are not probed directly.
- Not yet run against real AWS accounts.

## Example output

[`examples/`](examples/) contains a demo generated by `examples/generate_demo.py` against a
moto-simulated three-account organization. **It is mocked example data.** Confirmation in the
demo used a fake network.

## Development

```bash
pip install -e ".[dev]"
ruff check .
ruff format --check .
pytest
python examples/generate_demo.py
```

## License

MIT. Copyright (c) 2026 Carlos Gomez.
