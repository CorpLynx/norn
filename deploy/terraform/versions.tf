################################################################################
# Provider and Terraform version constraints
#
# Pinned with ~>: a provider or module upgrade is a change to your
# infrastructure that somebody should have reviewed. Only the AWS provider is
# used. There is deliberately no kubernetes or helm provider: everything inside
# the cluster is the kustomize overlay's job (deploy/k8s/overlays/eks-auto).
################################################################################

terraform {
  required_version = ">= 1.9.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # Remote state: uncomment and fill in for anything beyond a local lab.
  # Use a versioned, KMS-encrypted bucket with locking.
  #
  # backend "s3" {
  #   bucket       = "example-terraform-state"
  #   key          = "norn-central/terraform.tfstate"
  #   region       = "us-east-1"
  #   encrypt      = true
  #   use_lockfile = true
  # }
}
