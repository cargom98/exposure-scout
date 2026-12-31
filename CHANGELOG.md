# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-31

### Added

- Multi-account discovery using AWS Organizations `ListAccounts` or an explicit account list.
- Cross-account `AssumeRole` into a configurable read-only role (default `ExposureAuditRole`), with optional external ID.
- Collectors for internet-facing load balancers, API Gateway, CloudFront, Lambda function URLs, EC2 public IPs, Elastic IPs and world-open security groups, public RDS/Aurora instances, public EKS endpoints, non-VPC OpenSearch domains, public S3 buckets, and Route 53 public records.
- Route 53 mapping to discovered resources and dangling-DNS detection.
- Ownership from configurable tag keys plus account ID and name.
- Opt-in `--confirm` reachability checks: DNS, TCP, TLS certificate details and HTTP HEAD/GET.
- JSON, CSV, Markdown and SARIF output with summaries by account, service and severity.
- CI exit codes via `--fail-on` and `--fail-on-errors`.
- Least-privilege IAM policy, CloudFormation template for Identity Center trust, Terraform snippet, and deployment guide.
- `--sso` IAM Identity Center mode. It reads the access token cached by `aws sso login`
  through botocore (sso-session and legacy SSO profiles), lists accounts with
  `sso:ListAccounts` (keeping account names), and gets per-account credentials with
  `sso:GetRoleCredentials` for `--sso-role-name` (default `ExposureScanner`).
- `--sso-region` (default: the profile's `sso_region`) and explicit `--accounts` in SSO mode.
- Accounts without the permission set are recorded as `PermissionSetNotAssigned` scan errors.
- Missing or expired SSO tokens stop with a message asking the user to run `aws sso login`.
- `docs/setup-sso.md`, now the recommended quick setup in the README, plus the zero-deploy
  quick test with `OrganizationAccountAccessRole` or `AWSControlTowerExecution`.
- `iam/securityaudit-comparison.md` and an intentionally empty
  `iam/sso-permission-set-inline-policy.json`.
