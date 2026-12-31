# Deploying ExposureAuditRole with IAM Identity Center

This guide deploys the read-only `ExposureAuditRole` across an AWS Organization from a
**hub account** that is a delegated administrator, and lets a scanner run from an IAM
Identity Center permission set. Nothing here has been run against a real organization by
the authors of v0.1; review each command and try it in a non-production organization first.

Placeholders:

| Placeholder | Meaning |
|---|---|
| `<MGMT_PROFILE>` | CLI profile for the Organizations management account |
| `<HUB_PROFILE>` | CLI profile for the hub account, signed in through Identity Center or another admin role |
| `<HUB_ACCOUNT_ID>` | Hub account ID |
| `<MGMT_ACCOUNT_ID>` | Management account ID |
| `<ORG_ID>` | Organization ID, `o-xxxxxxxxxx` |
| `<ROOT_ID>` | Organization root ID, `r-xxxx` |
| `<REGION>` | One region for the StackSet. IAM is global, so one region is enough |

## 1. Let the hub list accounts (Organizations delegation policy)

`organizations:ListAccounts` is only available to the management account unless a
resource-based delegation policy grants it. Run in the management account:

```bash
aws organizations describe-organization --profile <MGMT_PROFILE> \
  --query 'Organization.[Id,MasterAccountId]' --output text

aws organizations list-roots --profile <MGMT_PROFILE> \
  --query 'Roots[0].Id' --output text

cat > org-delegation-policy.json <<'JSON'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowHubToListAccounts",
      "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::<HUB_ACCOUNT_ID>:root"},
      "Action": [
        "organizations:ListAccounts",
        "organizations:DescribeAccount",
        "organizations:DescribeOrganization",
        "organizations:ListRoots",
        "organizations:ListChildren",
        "organizations:ListAccountsForParent"
      ],
      "Resource": "*"
    }
  ]
}
JSON

aws organizations put-resource-policy \
  --content file://org-delegation-policy.json \
  --profile <MGMT_PROFILE>
```

If a resource policy already exists, read it with `aws organizations describe-resource-policy`
and add the statement instead of replacing it. The calling Identity Center role in the hub
also needs `organizations:ListAccounts` and `organizations:DescribeAccount` in its own
permission set (step 6).

## 2. Enable StackSets trusted access and register the hub

Run in the management account:

```bash
aws cloudformation activate-organizations-access --profile <MGMT_PROFILE>

aws organizations register-delegated-administrator \
  --account-id <HUB_ACCOUNT_ID> \
  --service-principal member.org.stacksets.cloudformation.amazonaws.com \
  --profile <MGMT_PROFILE>

aws organizations list-delegated-administrators \
  --service-principal member.org.stacksets.cloudformation.amazonaws.com \
  --profile <MGMT_PROFILE>
```

Trusted access must be enabled before a delegated administrator can manage service-managed
StackSets.

## 3. Create the service-managed StackSet from the hub

Run in the hub account. Deploy in **one region only**, because IAM roles are global and a
second region would try to create the same role name again.

```bash
aws cloudformation create-stack-set \
  --stack-set-name exposure-scout-exposure-audit-role \
  --template-body file://deploy/cloudformation/exposure-audit-role.yaml \
  --parameters \
      ParameterKey=HubAccountId,ParameterValue=<HUB_ACCOUNT_ID> \
      ParameterKey=OrgId,ParameterValue=<ORG_ID> \
  --capabilities CAPABILITY_NAMED_IAM \
  --permission-model SERVICE_MANAGED \
  --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false \
  --call-as DELEGATED_ADMIN \
  --region <REGION> \
  --profile <HUB_PROFILE>
```

To allow a different principal pattern, add
`ParameterKey=TrustedPrincipalArnPatterns,ParameterValue=<pattern1>,ParameterValue=<pattern2>`.
When omitted, the template trusts
`arn:aws:iam::<HUB_ACCOUNT_ID>:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_ExposureScanner_*`.
To require an external ID, add `ParameterKey=ExternalId,ParameterValue=<value>` and pass
`--external-id` to exposure-scout.

Add the instances, targeting the organization root so every member account (current and
future, through auto-deployment) gets the role:

```bash
aws cloudformation create-stack-instances \
  --stack-set-name exposure-scout-exposure-audit-role \
  --deployment-targets OrganizationalUnitIds=<ROOT_ID> \
  --regions <REGION> \
  --call-as DELEGATED_ADMIN \
  --region <REGION> \
  --profile <HUB_PROFILE>

aws cloudformation list-stack-instances \
  --stack-set-name exposure-scout-exposure-audit-role \
  --call-as DELEGATED_ADMIN \
  --region <REGION> \
  --profile <HUB_PROFILE> \
  --query 'Summaries[].[Account,Region,Status]' --output table
```

## 4. Deploy to the management account separately

Service-managed StackSets do not deploy to the management account. Create the same stack
there directly, from the management account:

```bash
aws cloudformation create-stack \
  --stack-name exposure-scout-exposure-audit-role \
  --template-body file://deploy/cloudformation/exposure-audit-role.yaml \
  --parameters \
      ParameterKey=HubAccountId,ParameterValue=<HUB_ACCOUNT_ID> \
      ParameterKey=OrgId,ParameterValue=<ORG_ID> \
  --capabilities CAPABILITY_NAMED_IAM \
  --region <REGION> \
  --profile <MGMT_PROFILE>
```

If the hub itself should be scanned, it is a member account and is covered by step 3,
provided the hub is under the targeted root.

## 5. Check service control policies

SCPs apply to IAM roles, including Identity Center roles and `ExposureAuditRole`. An SCP
that denies `sts:AssumeRole`, or denies the read actions in
`iam/exposure-audit-role-policy.json`, makes that account show up as a scan error
(usually `AccessDenied`) rather than as "no exposure".

```bash
aws organizations list-policies --filter SERVICE_CONTROL_POLICY --profile <MGMT_PROFILE> \
  --query 'Policies[].[Id,Name]' --output table

aws organizations list-targets-for-policy --policy-id <SCP_ID> --profile <MGMT_PROFILE>

aws organizations describe-policy --policy-id <SCP_ID> --profile <MGMT_PROFILE> \
  --query 'Policy.Content' --output text
```

Also check that no SCP restricts `aws:PrincipalOrgID` conditions in a way that excludes
the hub, and that the role name is not blocked by an IAM naming restriction.

## 6. Identity Center permission set

Create a permission set, for example `ExposureScanner`, assigned to the hub account only.
The role it creates is named like `AWSReservedSSO_ExposureScanner_<suffix>`, which matches
the default trust pattern. Attach this inline policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AssumeAuditRoleInOrg",
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::*:role/ExposureAuditRole"
    },
    {
      "Sid": "ListOrganizationAccounts",
      "Effect": "Allow",
      "Action": [
        "organizations:ListAccounts",
        "organizations:DescribeAccount"
      ],
      "Resource": "*"
    }
  ]
}
```

```bash
aws sso-admin list-instances --profile <MGMT_PROFILE>

aws sso-admin create-permission-set \
  --instance-arn <IDENTITY_CENTER_INSTANCE_ARN> \
  --name ExposureScanner \
  --session-duration PT4H \
  --profile <MGMT_PROFILE>

aws sso-admin put-inline-policy-to-permission-set \
  --instance-arn <IDENTITY_CENTER_INSTANCE_ARN> \
  --permission-set-arn <PERMISSION_SET_ARN> \
  --inline-policy file://exposure-scanner-inline-policy.json \
  --profile <MGMT_PROFILE>

aws sso-admin create-account-assignment \
  --instance-arn <IDENTITY_CENTER_INSTANCE_ARN> \
  --target-id <HUB_ACCOUNT_ID> \
  --target-type AWS_ACCOUNT \
  --permission-set-arn <PERMISSION_SET_ARN> \
  --principal-type GROUP \
  --principal-id <GROUP_ID> \
  --profile <MGMT_PROFILE>
```

Identity Center administration is normally done from the management account or a delegated
Identity Center administrator.

## 7. Run exposure-scout with an Identity Center profile

Configure a profile once:

```bash
aws configure sso
# or write ~/.aws/config:
# [profile exposure-scanner]
# sso_session = corp
# sso_account_id = <HUB_ACCOUNT_ID>
# sso_role_name = ExposureScanner
# region = <REGION>
```

Then:

```bash
aws sso login --profile exposure-scanner

exposure-scout --profile exposure-scanner --organization \
  --role-name ExposureAuditRole \
  --format markdown json --output-dir ./reports
```

exposure-scout uses the profile's credentials in the hub to call `organizations:ListAccounts`,
then assumes `ExposureAuditRole` in each account. Add `--external-id` if the role
requires one. Leave `--confirm` off until you have confirmed you are authorized to probe
the discovered endpoints.
