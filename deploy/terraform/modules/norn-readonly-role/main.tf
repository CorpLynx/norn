# NornReadOnly for one account. Use it with a provider alias for another account:
#
#   module "spoke" {
#     source       = "./modules/norn-readonly-role"
#     providers    = { aws = aws.spoke }
#     hub_role_arn = aws_iam_role.hub.arn
#     external_id  = var.external_id
#   }

data "aws_iam_policy_document" "trust" {
  statement {
    actions = var.allow_session_tag ? ["sts:AssumeRole", "sts:TagSession"] : ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [var.hub_role_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = [var.external_id]
    }
  }
}

resource "aws_iam_role" "this" {
  name               = var.role_name
  description        = "Read-only access for Norn (Norn Central hub role)."
  assume_role_policy = data.aws_iam_policy_document.trust.json
  tags               = var.tags
}

# One source of truth: the same file the CloudFormation StackSet is checked against.
resource "aws_iam_role_policy" "read_only" {
  name   = "norn-readonly"
  role   = aws_iam_role.this.id
  policy = file("${path.module}/../../../../iam/norn-readonly-policy.json")
}
