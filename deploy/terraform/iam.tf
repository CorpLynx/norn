################################################################################
# Hub role: the identity the Norn Central pod runs as (EKS Pod Identity, D26)
#
# It can do exactly one thing: assume NornReadOnly in the listed accounts.
################################################################################

data "aws_iam_policy_document" "hub_trust" {
  statement {
    actions = ["sts:AssumeRole", "sts:TagSession"]
    principals {
      type        = "Service"
      identifiers = ["pods.eks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "hub" {
  name               = "${var.cluster_name}-hub"
  description        = "Norn Central pod identity; may only assume NornReadOnly in the spoke accounts."
  assume_role_policy = data.aws_iam_policy_document.hub_trust.json
}

data "aws_iam_policy_document" "hub_permissions" {
  statement {
    sid       = "AssumeNornReadOnly"
    actions   = ["sts:AssumeRole"]
    resources = [for id in local.spoke_account_ids : "arn:${local.partition}:iam::${id}:role/NornReadOnly"]

    dynamic "condition" {
      for_each = var.organization_id == null ? [] : [var.organization_id]
      content {
        test     = "StringEquals"
        variable = "aws:ResourceOrgID"
        values   = [condition.value]
      }
    }
  }

  # AWS account discovery (docs/autodiscovery-spec.md 6.1): exactly the one NornOrgReader role, when it is given.
  dynamic "statement" {
    for_each = var.org_reader_role_arn == null ? [] : [var.org_reader_role_arn]
    content {
      sid       = "AssumeNornOrgReader"
      actions   = ["sts:AssumeRole"]
      resources = [statement.value]
    }
  }
}

resource "aws_iam_role_policy" "hub" {
  name   = "assume-norn-readonly"
  role   = aws_iam_role.hub.id
  policy = data.aws_iam_policy_document.hub_permissions.json

  lifecycle {
    precondition {
      condition     = length(local.spoke_account_ids) > 0
      error_message = "Set spoke_account_ids or create_local_spoke_role: the hub role needs at least one account to assume NornReadOnly in."
    }
    precondition {
      condition     = !var.create_local_spoke_role || var.external_id != null
      error_message = "create_local_spoke_role needs external_id."
    }
  }
}

# Session tags are off: Norn does not use them, and they are transitive.
resource "aws_eks_pod_identity_association" "norn_central" {
  cluster_name         = module.eks.cluster_name
  namespace            = local.namespace
  service_account      = local.service_account
  role_arn             = aws_iam_role.hub.arn
  disable_session_tags = true
}

################################################################################
# NornReadOnly in this account (optional)
################################################################################

# Uses the same module as any other account (README, "NornReadOnly in other accounts"). Session tags stay off to match
# the association above.
module "local_spoke_role" {
  count  = var.create_local_spoke_role ? 1 : 0
  source = "./modules/norn-readonly-role"

  hub_role_arn      = aws_iam_role.hub.arn
  external_id       = var.external_id
  allow_session_tag = false
}
