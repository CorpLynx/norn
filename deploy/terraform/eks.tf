################################################################################
# EKS with Auto Mode
#
# Auto Mode runs the nodes, the Pod Identity agent, EBS block storage and the
# load balancer controller for us: no node groups, no add-ons to manage.
################################################################################

module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "~> 21.0"

  name               = var.cluster_name
  kubernetes_version = var.kubernetes_version

  vpc_id     = local.vpc_id
  subnet_ids = local.subnet_ids

  # Private endpoint; public only for the listed CIDRs (none by default).
  endpoint_private_access      = true
  endpoint_public_access       = length(var.public_access_cidrs) > 0
  endpoint_public_access_cidrs = var.public_access_cidrs

  compute_config = {
    enabled    = true
    node_pools = ["general-purpose"]
  }

  # Secrets encryption with a KMS key the module creates (rotation on).
  create_kms_key    = true
  encryption_config = { resources = ["secrets"] }

  enabled_log_types                      = ["api", "audit", "authenticator"]
  create_cloudwatch_log_group            = true
  cloudwatch_log_group_retention_in_days = var.log_retention_days

  # Access entries, not aws-auth. The creator is not made admin implicitly:
  # list who administers the cluster in admin_principal_arns.
  authentication_mode                      = "API"
  enable_cluster_creator_admin_permissions = false
  access_entries                           = local.admin_access_entries

  tags = local.tags
}
