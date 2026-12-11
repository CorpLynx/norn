data "aws_availability_zones" "available" {
  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  azs        = slice(data.aws_availability_zones.available.names, 0, 3)

  create_vpc = var.vpc_id == null
  vpc_id     = local.create_vpc ? module.vpc[0].vpc_id : var.vpc_id
  subnet_ids = local.create_vpc ? module.vpc[0].private_subnets : var.private_subnet_ids

  # These must match deploy/k8s (the namespace and ServiceAccount of the overlay).
  namespace       = "norn-central"
  service_account = "norn-central"

  # The accounts the hub role may assume NornReadOnly in; the cluster's own account is added when its local role is made.
  spoke_account_ids = distinct(concat(var.spoke_account_ids, var.create_local_spoke_role ? [local.account_id] : []))

  tags = merge(var.tags, {
    Application = "norn-central"
    ManagedBy   = "terraform"
  })

  # One EKS access entry per admin principal, with the cluster-admin policy (the cluster creator is not implicit admin).
  admin_access_entries = {
    for idx, arn in var.admin_principal_arns : "admin-${idx}" => {
      principal_arn = arn
      policy_associations = {
        admin = {
          policy_arn   = "arn:${local.partition}:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"
          access_scope = { type = "cluster" }
        }
      }
    }
  }
}
