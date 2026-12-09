################################################################################
# Core
################################################################################

variable "region" {
  description = "AWS region for the cluster."
  type        = string
  default     = "us-east-1"
}

variable "cluster_name" {
  description = "Cluster name. Also prefixes the VPC and IAM role names. Changing it replaces the cluster."
  type        = string
  default     = "norn-central"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$", var.cluster_name))
    error_message = "cluster_name must be lowercase alphanumeric with hyphens, 3-40 characters."
  }
}

variable "kubernetes_version" {
  description = "Kubernetes minor version. Upgrade one minor version at a time; you cannot downgrade."
  type        = string
  default     = "1.34"

  validation {
    condition     = can(regex("^1\\.[0-9]{2}$", var.kubernetes_version))
    error_message = "kubernetes_version must look like 1.34."
  }
}

variable "tags" {
  description = "Additional tags applied to every resource that supports tagging."
  type        = map(string)
  default     = {}
}

################################################################################
# Network
################################################################################

variable "vpc_cidr" {
  description = "CIDR of the new VPC. Ignored when vpc_id is set."
  type        = string
  default     = "10.60.0.0/16"

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0))
    error_message = "vpc_cidr must be a valid CIDR block."
  }
}

variable "vpc_id" {
  description = "Use this existing VPC instead of creating one. Needs private_subnet_ids too."
  type        = string
  default     = null

  validation {
    condition     = var.vpc_id == null || can(regex("^vpc-[0-9a-f]+$", var.vpc_id))
    error_message = "vpc_id must look like vpc-0123abcd, or be null."
  }
}

variable "private_subnet_ids" {
  description = <<-EOT
    Private subnets of the existing VPC, in at least two AZs, with a route to the internet or
    to the endpoints for ECR, STS and the device networks. Tag them kubernetes.io/role/internal-elb=1
    for the internal load balancer. Required when vpc_id is set; ignored otherwise.
  EOT
  type        = list(string)
  default     = []
}

variable "public_access_cidrs" {
  description = "CIDRs allowed to reach the public Kubernetes API endpoint. Empty (the default) keeps the endpoint private."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for c in var.public_access_cidrs : can(cidrhost(c, 0)) && c != "0.0.0.0/0"])
    error_message = "public_access_cidrs must be valid CIDRs and must not be 0.0.0.0/0."
  }
}

################################################################################
# Access and identity
################################################################################

variable "admin_principal_arns" {
  description = "IAM role or user ARNs that get cluster-admin through EKS access entries."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for a in var.admin_principal_arns : can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:(role|user)/", a))])
    error_message = "admin_principal_arns must be IAM role or user ARNs."
  }
}

variable "spoke_account_ids" {
  description = "Account IDs in which the hub role may assume NornReadOnly. Nothing else is allowed."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for a in var.spoke_account_ids : can(regex("^[0-9]{12}$", a))])
    error_message = "Each spoke account ID must be 12 digits."
  }
}

variable "org_reader_role_arn" {
  description = "Optional ARN of NornOrgReader in the management account (deploy/iam/org-reader-role.yaml). When set, the hub role may also assume exactly this role, for AWS account discovery."
  type        = string
  default     = null

  validation {
    condition     = var.org_reader_role_arn == null || can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_-]{1,64}$", var.org_reader_role_arn))
    error_message = "org_reader_role_arn must be an IAM role ARN."
  }
}

variable "organization_id" {
  description = "AWS Organizations ID (o-...). When set, the hub role may only assume roles in that organization."
  type        = string
  default     = null

  validation {
    condition     = var.organization_id == null || can(regex("^o-[a-z0-9]{10,32}$", var.organization_id))
    error_message = "organization_id must look like o-abc123def4, or be null."
  }
}

variable "external_id" {
  description = "sts:ExternalId that NornReadOnly requires (set the same value as external_id in Norn's account config). Needed when create_local_spoke_role is true."
  type        = string
  default     = null
  sensitive   = true

  validation {
    condition     = var.external_id == null ? true : length(var.external_id) >= 8
    error_message = "external_id must be at least 8 characters."
  }
}

variable "create_local_spoke_role" {
  description = "Also create NornReadOnly in the cluster's own account, and allow the hub role to assume it."
  type        = bool
  default     = false
}

################################################################################
# Registry and logs
################################################################################

variable "ecr_repository_name" {
  description = "ECR repository for the Norn Central image."
  type        = string
  default     = "norn-central"
}

variable "log_retention_days" {
  description = "Retention of the control-plane log group."
  type        = number
  default     = 30
}
