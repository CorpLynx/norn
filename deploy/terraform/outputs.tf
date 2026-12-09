output "cluster_name" {
  description = "EKS cluster name."
  value       = module.eks.cluster_name
}

output "cluster_endpoint" {
  description = "Kubernetes API endpoint."
  value       = module.eks.cluster_endpoint
}

output "region" {
  description = "AWS region."
  value       = var.region
}

output "ecr_repository_url" {
  description = "Push the Norn Central image here; use it in the eks-auto overlay."
  value       = aws_ecr_repository.norn_central.repository_url
}

output "hub_role_arn" {
  description = "Trust this role in NornReadOnly in each other account."
  value       = aws_iam_role.hub.arn
}

output "kubeconfig_command" {
  description = "Writes the kubeconfig entry for this cluster."
  value       = "aws eks update-kubeconfig --region ${var.region} --name ${module.eks.cluster_name}"
}
