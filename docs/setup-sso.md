# Quick setup with IAM Identity Center (SSO)

This is the recommended way to try exposure-scout across an organization when people sign in
through IAM Identity Center. Each user signs in once with `aws sso login`, and exposure-scout
uses that login to list the accounts the user can access and to get credentials for the
`ExposureScanner` permission set in each account. No cross-account audit role has to be
deployed.

The trade-off: permission sets are assigned per account, so new accounts need a new
assignment (step 3). For unattended or scheduled scans, use the hub role and StackSet
option in [deploy-identity-center.md](deploy-identity-center.md).

Placeholders: `<INSTANCE_ARN>`, `<IDENTITY_STORE_ID>`, `<GROUP_ID>`, `<PERMISSION_SET_ARN>`.

## 1. Create the ExposureScanner permission set

In the IAM Identity Center console: **Permission sets > Create permission set > Custom**,
name `ExposureScanner`, attach the AWS managed policy **SecurityAudit**, and set the
session duration (for example 4 hours, long enough for a full organization scan).

SecurityAudit covers every read action exposure-scout's collectors use. This was checked against
SecurityAudit policy version v96; see [`iam/securityaudit-comparison.md`](../iam/securityaudit-comparison.md).
No inline policy is needed. [`iam/sso-permission-set-inline-policy.json`](../iam/sso-permission-set-inline-policy.json)
is intentionally empty.

CLI equivalent, from the management account or a delegated Identity Center administrator:

```bash
aws sso-admin list-instances --query 'Instances[0].[InstanceArn,IdentityStoreId]' --output text

aws sso-admin create-permission-set \
  --instance-arn <INSTANCE_ARN> \
  --name ExposureScanner \
  --description "Read-only access for exposure-scout public endpoint scans" \
  --session-duration PT4H

# note the PermissionSetArn from the output
aws sso-admin attach-managed-policy-to-permission-set \
  --instance-arn <INSTANCE_ARN> \
  --permission-set-arn <PERMISSION_SET_ARN> \
  --managed-policy-arn arn:aws:iam::aws:policy/SecurityAudit
```

Only if a future SecurityAudit version no longer covers a collector action, add the missing
actions to the inline policy file and run:

```bash
aws sso-admin put-inline-policy-to-permission-set \
  --instance-arn <INSTANCE_ARN> \
  --permission-set-arn <PERMISSION_SET_ARN> \
  --inline-policy file://iam/sso-permission-set-inline-policy.json
```

## 2. Assign it to the security team on all accounts

Console: **AWS accounts**, select every account with the multi-select checkboxes, choose
**Assign users or groups**, pick the security group, then pick `ExposureScanner`.

CLI equivalent: find the group, then assign the permission set to it in each account.

```bash
aws identitystore list-groups \
  --identity-store-id <IDENTITY_STORE_ID> \
  --filters AttributePath=DisplayName,AttributeValue=SecurityTeam \
  --query 'Groups[0].GroupId' --output text

aws organizations list-accounts --query 'Accounts[?State==`ACTIVE`].Id' --output text > account-ids.txt

for acct in $(cat account-ids.txt); do
  aws sso-admin create-account-assignment \
    --instance-arn <INSTANCE_ARN> \
    --target-id "$acct" \
    --target-type AWS_ACCOUNT \
    --permission-set-arn <PERMISSION_SET_ARN> \
    --principal-type GROUP \
    --principal-id <GROUP_ID>
done

aws sso-admin provision-permission-set \
  --instance-arn <INSTANCE_ARN> \
  --permission-set-arn <PERMISSION_SET_ARN> \
  --target-type ALL_PROVISIONED_ACCOUNTS
```

`provision-permission-set` pushes the permission set definition to accounts where it is
already assigned. Check progress with
`aws sso-admin describe-permission-set-provisioning-status`.

## 3. New accounts

Assignments are not inherited by accounts created later. When a new account joins the
organization, assign `ExposureScanner` to it too (console multi-select, or the
`create-account-assignment` command above with the new account ID). Until then, if the
user has some other permission set in that account, exposure-scout lists the account and records
a `PermissionSetNotAssigned` scan error for it. If the user has no access at all there,
`sso:ListAccounts` does not return the account, so it is not scanned.

## 4. Configure a profile and run

Add an sso-session profile to `~/.aws/config`:

```ini
[sso-session corp]
sso_start_url = https://example.awsapps.com/start
sso_region = us-east-1
sso_registration_scopes = sso:account:access

[profile exposure-scout]
sso_session = corp
region = us-east-1
output = json
```

Legacy SSO profiles (with `sso_start_url`, `sso_region`, `sso_account_id` and
`sso_role_name` directly in the profile) also work.

Then:

```bash
aws sso login --profile exposure-scout
# or: aws sso login --sso-session corp

exposure-scout --sso --profile exposure-scout --format markdown json --output-dir ./reports
```

Options:

| Option | Default | Purpose |
|---|---|---|
| `--sso` | off | Use the cached IAM Identity Center login |
| `--sso-role-name` | `ExposureScanner` | Permission set to use in each account |
| `--sso-region` | the profile's `sso_region` | Region of the IAM Identity Center instance |
| `--accounts`, `--accounts-file` | all accounts returned by SSO | Scan only these accounts; names still come from the SSO list |

`--sso` cannot be combined with `--organization`, `--role-name`, `--external-id` or
`--no-assume-role`.

If the cached token is missing or expired, exposure-scout stops with a message asking you to run
`aws sso login --profile <profile>`.

## 5. Notes

- **SCPs.** Service control policies still apply to the permission-set role. If an SCP denies
  a read action, that collector records an `AccessDenied` error for the account.
- **Regions.** `--regions` limits the scan. Without it, exposure-scout scans every region enabled
  in each account, which takes longer and makes more API calls. The `region` in the profile
  does not limit the scan.
- **Console access.** A permission set assigned to people also lets them sign in to the AWS
  console of those accounts with SecurityAudit's read-only access. Assign it only to the
  group that should have that access.
- **Unattended runs.** SSO logins expire and need a person to sign in. For scheduled scans,
  deploy the `ExposureAuditRole` from a hub account as described in
  [deploy-identity-center.md](deploy-identity-center.md).
