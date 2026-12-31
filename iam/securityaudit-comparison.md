# Collector permissions vs AWS-managed SecurityAudit

Source: AWS Managed Policy Reference, **SecurityAudit**, policy version **v96 (default)**,
fetched from https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html
on 2026-12-31. The extracted policy document is saved next to this file as
`aws-managed-SecurityAudit.json`.

SecurityAudit v96 has two Allow statements: one with 1,521 actions on `Resource: "*"`,
and one `apigateway:GET` limited to a list of API Gateway read resources that includes
`/restapis`, `/restapis/*`, `/apis` and `/apis/*`.

| Collector | API call | IAM action | In SecurityAudit v96 |
|---|---|---|---|
| (regions) | ec2:DescribeRegions | ec2:DescribeRegions | yes, via `ec2:Describe*` |
| elb | elbv2/elb DescribeLoadBalancers | elasticloadbalancing:DescribeLoadBalancers | yes, via `elasticloadbalancing:Describe*` |
| elb | elbv2 DescribeListeners | elasticloadbalancing:DescribeListeners | yes, via `elasticloadbalancing:Describe*` |
| elb | elbv2/elb DescribeTags | elasticloadbalancing:DescribeTags | yes, via `elasticloadbalancing:Describe*` |
| elb, ec2 | DescribeSecurityGroups | ec2:DescribeSecurityGroups | yes, via `ec2:Describe*` |
| ec2 | DescribeInstances | ec2:DescribeInstances | yes, via `ec2:Describe*` |
| ec2 | DescribeAddresses | ec2:DescribeAddresses | yes, via `ec2:Describe*` |
| apigateway | GetRestApis, GetApis | apigateway:GET | yes |
| cloudfront | ListDistributions | cloudfront:ListDistributions | yes, via `cloudfront:List*` |
| cloudfront | ListTagsForResource | cloudfront:ListTagsForResource | yes, via `cloudfront:List*` |
| lambda | ListFunctions | lambda:ListFunctions | yes, via `lambda:List*` |
| lambda | ListFunctionUrlConfigs | lambda:ListFunctionUrlConfigs | yes, via `lambda:List*` |
| lambda | GetFunctionUrlConfig | lambda:GetFunctionUrlConfig | yes, listed explicitly |
| lambda | ListTags | lambda:ListTags | yes, via `lambda:List*` |
| rds | DescribeDBInstances | rds:DescribeDBInstances | yes, via `rds:Describe*` |
| rds | DescribeDBClusters | rds:DescribeDBClusters | yes, via `rds:Describe*` |
| rds | ListTagsForResource | rds:ListTagsForResource | yes, listed explicitly |
| eks | ListClusters | eks:ListClusters | yes, listed explicitly |
| eks | DescribeCluster | eks:DescribeCluster | yes, listed explicitly |
| opensearch | ListDomainNames | es:ListDomainNames | yes, listed explicitly |
| opensearch | DescribeDomains | es:DescribeDomains | yes, via `es:Describe*` |
| opensearch | ListTags | es:ListTags | yes, listed explicitly |
| s3 | ListBuckets | s3:ListAllMyBuckets | yes, listed explicitly |
| s3 | GetBucketLocation | s3:GetBucketLocation | yes, via `s3:GetBucket*` |
| s3 | GetBucketPolicyStatus | s3:GetBucketPolicyStatus | yes, via `s3:GetBucket*` |
| s3 | GetBucketAcl | s3:GetBucketAcl | yes, via `s3:GetBucket*` |
| s3 | GetPublicAccessBlock (bucket) | s3:GetBucketPublicAccessBlock | yes, via `s3:GetBucket*` |
| s3 | s3control GetPublicAccessBlock (account) | s3:GetAccountPublicAccessBlock | yes, listed explicitly |
| s3 | GetBucketWebsite | s3:GetBucketWebsite | yes, via `s3:GetBucket*` |
| s3 | GetBucketTagging | s3:GetBucketTagging | yes, via `s3:GetBucket*` |
| route53 | ListHostedZones | route53:ListHostedZones | yes, via `route53:List*` |
| route53 | ListResourceRecordSets | route53:ListResourceRecordSets | yes, via `route53:List*` |
| elasticbeanstalk | DescribeEnvironments | elasticbeanstalk:DescribeEnvironments | yes, via `elasticbeanstalk:Describe*` |

## Result

SecurityAudit v96 allows every action the collectors call. **No inline policy is needed**
for the `ExposureScanner` permission set. `sso-permission-set-inline-policy.json`
therefore contains an empty `Statement` list and should not be attached.

`sts:GetCallerIdentity` is not in SecurityAudit, but the collectors never call it. It is
only used when exposure-scout picks the caller's own account as the scan target, which does not
happen in `--sso` mode.

`sso:ListAccounts` and `sso:GetRoleCredentials` are IAM Identity Center portal calls
authorized by the user's permission-set assignment, not by IAM policies in the target
account, so they are not part of this comparison.

AWS can change managed policies. If a future SecurityAudit version removes an action, the
affected collector records an `AccessDenied` scan error instead of failing.
