# exposure-scout report

> **MOCKED EXAMPLE DATA.** Generated against a moto-simulated AWS Organization. Account IDs, resources and confirmation results are fictitious.

- Tool version: 0.1.0
- Started: 2026-12-31T19:19:06+00:00 (UTC)
- Accounts scanned: 3
- Reachability confirmation: enabled
- Findings: 24
- Errors: 0

## Summary by severity

| Severity | Findings |
|---|---:|
| critical | 3 |
| high | 7 |
| medium | 10 |
| low | 2 |
| info | 2 |

## Summary by account

| Account | Name | Total | critical | high | medium | low | info |
|---|---|---:|---:|---:|---:|---:|---:|
| 123456789012 | master | 0 | 0 | 0 | 0 | 0 | 0 |
| 678118805379 | prod | 16 | 2 | 5 | 6 | 1 | 2 |
| 955028756169 | dev | 8 | 1 | 2 | 4 | 1 | 0 |

## Summary by service

| Service | Findings |
|---|---:|
| apigateway | 2 |
| cloudfront | 1 |
| ec2 | 6 |
| eks | 2 |
| elb | 3 |
| lambda | 2 |
| opensearch | 1 |
| rds | 2 |
| route53 | 3 |
| s3 | 2 |

## Confirmation results

| Status | Findings |
|---|---:|
| confirmed-reachable | 12 |
| filtered | 4 |
| skipped | 3 |
| unreachable | 2 |
| unresolved | 3 |

## Findings

| Severity | Account | Region | Service | Resource | Endpoint(s) | Exposure | Owner | DNS | Confirmation |
|---|---|---|---|---|---|---|---|---|---|
| critical | 678118805379 (prod) | us-east-1 | ec2 | security-group/sg-49d7495a9265326c3 | - | security group allows inbound traffic from 0.0.0.0/0 or ::/0 | (no ownership tags) | - | skipped |
| critical | 678118805379 (prod) | us-east-1 | lambda | function-url/webhook-receiver | a78511ab28a742fbacfbcdf63a1936e6.lambda-url.us-east-1.on.aws | Lambda function URL with AuthType NONE (no authentication) | app=webhooks, owner=integrations | - | confirmed-reachable |
| critical | 955028756169 (dev) | eu-west-1 | ec2 | security-group/sg-317cdf8e866903306 | - | security group allows inbound traffic from 0.0.0.0/0 or ::/0 | (no ownership tags) | - | skipped |
| high | 678118805379 (prod) | us-east-1 | eks | cluster/prod-cluster | twduvhxj1m4xckc6e0cv.qsd.us-east-1.eks.amazonaws.com | EKS public API endpoint open to 0.0.0.0/0 | app=platform, team=platform | - | confirmed-reachable |
| high | 678118805379 (prod) | global | route53 | dangling-dns/assets-old.example.com/CNAME | assets-old.example.com | DNS record points at s3-website target example-retired-assets.s3-website-us-east-1.amazonaws.com that was not found in the scanned accounts (possible subdomain takeover if the target can be re-registered) | (no ownership tags) | assets-old.example.com (CNAME) | unresolved |
| high | 678118805379 (prod) | global | route53 | dangling-dns/legacy-cdn.example.com/CNAME | legacy-cdn.example.com | DNS record points at cloudfront target d111111abcdef8.cloudfront.net that was not found in the scanned accounts (possible subdomain takeover if the target can be re-registered) | (no ownership tags) | legacy-cdn.example.com (CNAME) | unresolved |
| high | 678118805379 (prod) | global | route53 | dangling-dns/old-portal.example.com/CNAME | old-portal.example.com | DNS record points at elb target portal-lb-1234567890.us-east-1.elb.amazonaws.com that was not found in the scanned accounts (possible subdomain takeover if the target can be re-registered) | (no ownership tags) | old-portal.example.com (CNAME) | unresolved |
| high | 678118805379 (prod) | us-east-1 | s3 | bucket/example-prod-assets | example-prod-assets.s3.us-east-1.amazonaws.com | public S3 bucket: bucket policy grants public access | app=shop, team=commerce | - | confirmed-reachable |
| high | 955028756169 (dev) | eu-west-1 | opensearch | domain/dev-search | dev-search.eu-west-1.es.amazonaws.com | OpenSearch domain is not in a VPC (public endpoint) | (no ownership tags) | - | confirmed-reachable |
| high | 955028756169 (dev) | eu-west-1 | s3 | bucket/example-dev-public-acl | example-dev-public-acl.s3.eu-west-1.amazonaws.com | public S3 bucket: bucket ACL grants public access | (no ownership tags) | - | confirmed-reachable |
| medium | 678118805379 (prod) | us-east-1 | apigateway | rest-api/3bjd1pxjrv | 3bjd1pxjrv.execute-api.us-east-1.amazonaws.com | public REST API endpoint | app=orders, team=commerce | - | confirmed-reachable |
| medium | 678118805379 (prod) | us-east-1 | apigateway | websocket-api/nkkucrdu | nkkucrdu.execute-api.us-east-1.amazonaws.com | public WEBSOCKET API endpoint | app=events, team=platform | - | confirmed-reachable |
| medium | 678118805379 (prod) | us-east-1 | ec2 | instance/i-a6b7672b485a0c614 | 54.214.163.188 | EC2 instance with a public IP address | app=bastion, owner=infra, environment=prod | - | filtered |
| medium | 678118805379 (prod) | us-east-1 | ec2 | security-group/sg-8de9af779685b9686 | - | security group allows inbound traffic from 0.0.0.0/0 or ::/0 | (no ownership tags) | - | skipped |
| medium | 678118805379 (prod) | us-east-1 | elb | application-load-balancer/shop-alb | shop-alb-1.us-east-1.elb.amazonaws.com | internet-facing load balancer | app=shop, team=commerce, environment=prod | shop.example.com (A alias) | confirmed-reachable |
| medium | 678118805379 (prod) | us-east-1 | rds | db-instance/legacy-reporting | legacy-reporting.aaaaaaaaaa.us-east-1.rds.amazonaws.com | RDS DB instance is publicly accessible | app=reporting, team=analytics | - | filtered |
| medium | 955028756169 (dev) | eu-west-1 | ec2 | instance/i-8353e4b823d1b8187 | 54.214.46.219 | EC2 instance with a public IP address | app=sandbox, owner=dev, environment=dev | - | filtered |
| medium | 955028756169 (dev) | eu-west-1 | eks | cluster/dev-cluster | twduvhxj1m4xckc6e0cv.qsd.eu-west-1.eks.amazonaws.com | EKS public API endpoint restricted by CIDR | environment=dev | - | confirmed-reachable |
| medium | 955028756169 (dev) | eu-west-1 | elb | classic-load-balancer/dev-classic | dev-classic.us-east-1.elb.amazonaws.com | internet-facing classic load balancer | (no ownership tags) | - | confirmed-reachable |
| medium | 955028756169 (dev) | eu-west-1 | rds | db-instance/dev-db | dev-db.aaaaaaaaaa.eu-west-1.rds.amazonaws.com | RDS DB instance is publicly accessible | app=sandbox, environment=dev | - | filtered |
| low | 678118805379 (prod) | global | cloudfront | distribution/FVUPCNJODN9IL | x78fv8mgti0vm.cloudfront.net | CloudFront distribution | (no ownership tags) | www.example.com (A alias) | confirmed-reachable |
| low | 955028756169 (dev) | eu-west-1 | ec2 | elastic-ip/eipalloc-548454324eef26388 | 127.122.62.86 | Elastic IP not associated with an instance | (no ownership tags) | - | confirmed-reachable |
| info | 678118805379 (prod) | us-east-1 | elb | network-load-balancer/payments-nlb | payments-nlb-1.us-east-1.elb.amazonaws.com | internet-facing load balancer | app=payments, team=payments, environment=prod | - | unreachable |
| info | 678118805379 (prod) | us-east-1 | lambda | function-url/report-export | ec63fa46d6d344f3aec44e69b3161d25.lambda-url.us-east-1.on.aws | Lambda function URL with AuthType AWS_IAM | app=reports, owner=finance | - | unreachable |
