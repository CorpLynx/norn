# Norn Central cluster (Terraform)

A small EKS cluster to host Norn Central (`docs/central-spec.md`, section 11.1). Terraform builds the cluster, the
identity and the image registry only. Everything inside the cluster is the kustomize overlay
(`deploy/k8s/overlays/eks-auto`), so there is no Kubernetes or Helm provider and no two-phase apply.

## What it creates

- A VPC (three AZs, private and public subnets, one NAT gateway, load balancer discovery tags), or your own VPC
  and private subnets (`vpc_id`, `private_subnet_ids`).
- An EKS cluster in Auto Mode (general-purpose node pool; it includes the Pod Identity agent, EBS storage and the
  ALB controller). API authentication by access entries for `admin_principal_arns`. The API endpoint is private;
  `public_access_cidrs` opens it to those CIDRs only. Secrets are encrypted with a KMS key; control-plane logs (api,
  audit, authenticator) are kept 30 days.
- The hub role: trusted by `pods.eks.amazonaws.com`, allowed only `sts:AssumeRole` on `NornReadOnly` in
  `spoke_account_ids` (and only inside `organization_id` when set), tied to namespace `norn-central`, service
  account `norn-central` by a Pod Identity association with session tags off.
- An ECR repository `norn-central` (immutable tags, scan on push, last 20 images kept).
- Optionally `NornReadOnly` in the cluster's own account (`create_local_spoke_role`, needs `external_id`).

## Rough monthly cost (check current prices for your region)

- EKS control plane: about 73 USD.
- Auto Mode management fee: a surcharge on each EC2 instance it runs (roughly 12 percent of the on-demand price).
- Nodes: one or two small instances for one replica; the node pool scales to what the pod needs.
- NAT gateway: about 33 USD plus data processing per GB.
- Smaller items: ALB, EBS volume (10 Gi), KMS key, logs, ECR storage.

Expect on the order of 150 to 200 USD per month. Destroy the lab when you are done with it.

## Apply order

1. `cp terraform.tfvars.example terraform.tfvars`, fill it in, then `terraform init && terraform apply`.
2. Build the image and push it to the `ecr_repository_url` output (`deploy/Dockerfile`; tags are immutable, so use a
   version or digest, not `latest`).
3. Run the `kubeconfig_command` output (`aws eks update-kubeconfig ...`) as one of the admin principals.
4. Put the image and the placeholders in `deploy/k8s/overlays/eks-auto`, then `kubectl apply -k deploy/k8s/overlays/eks-auto`.
5. Create the Entra and oauth2-proxy secrets as `deploy/README.md` describes.

The ACM certificate, DNS and the identity provider are outside Terraform.

## NornReadOnly in other accounts

Each account the hub role may read needs a `NornReadOnly` role that trusts the `hub_role_arn` output and requires
the external id. Two ways:

- This module with a provider alias:

  ```hcl
  provider "aws" {
    alias  = "spoke"
    region = var.region
    assume_role { role_arn = "arn:aws:iam::<account-id>:role/<admin-role>" }
  }

  module "spoke" {
    source       = "./modules/norn-readonly-role"
    providers    = { aws = aws.spoke }
    hub_role_arn = aws_iam_role.hub.arn
    external_id  = var.external_id
  }
  ```

  Add the account id to `spoke_account_ids` as well, or the hub role will not be allowed to assume it.
- The CloudFormation StackSet in `deploy/iam/` (`spoke-role.yaml`), for many accounts at once.

The policy comes from `iam/norn-readonly-policy.json` in both cases.

## Checks without AWS

`terraform fmt -recursive`, `terraform init -backend=false` and `terraform validate`. Do not run `plan` or `apply`
except when you mean to build it.
