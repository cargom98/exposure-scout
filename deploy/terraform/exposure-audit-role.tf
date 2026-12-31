# Terraform snippet: deploy ExposureAuditRole into ONE member account.
# IAM is global, so apply this once per account (for example with a provider alias per
# account, or from a pipeline that assumes an admin role in each account).
# For org-wide rollout, the CloudFormation StackSet in deploy/cloudformation is simpler.

variable "hub_account_id" {
  description = "Hub (delegated administrator) account whose Identity Center roles may assume the audit role."
  type        = string
}

variable "org_id" {
  description = "AWS Organizations ID (o-xxxxxxxxxx)."
  type        = string
}

variable "trusted_principal_arn_patterns" {
  description = "aws:PrincipalArn patterns allowed to assume the role."
  type        = list(string)
  default     = []
}

variable "external_id" {
  description = "Optional external ID. Leave empty to not require one."
  type        = string
  default     = ""
  sensitive   = true
}

data "aws_partition" "current" {}

locals {
  principal_patterns = length(var.trusted_principal_arn_patterns) > 0 ? var.trusted_principal_arn_patterns : [
    "arn:${data.aws_partition.current.partition}:iam::${var.hub_account_id}:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_ExposureScanner_*"
  ]
}

data "aws_iam_policy_document" "trust" {
  statement {
    sid     = "IdentityCenterHubPrincipals"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${var.hub_account_id}:root"]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:PrincipalArn"
      values   = local.principal_patterns
    }

    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalOrgID"
      values   = [var.org_id]
    }

    dynamic "condition" {
      for_each = var.external_id == "" ? [] : [var.external_id]
      content {
        test     = "StringEquals"
        variable = "sts:ExternalId"
        values   = [condition.value]
      }
    }
  }
}

resource "aws_iam_role" "exposure_audit" {
  name                 = "ExposureAuditRole"
  description          = "Read-only role used by exposure-scout to inventory internet-facing endpoints."
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "exposure_audit" {
  name   = "exposure-scout-read-only"
  role   = aws_iam_role.exposure_audit.id
  policy = file("${path.module}/../../iam/exposure-audit-role-policy.json")
}

output "exposure_audit_role_arn" {
  value = aws_iam_role.exposure_audit.arn
}
