output "role_arn" {
  description = "ARN of the NornReadOnly role."
  value       = aws_iam_role.this.arn
}
