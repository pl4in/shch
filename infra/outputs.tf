output "instance_id" {
  value = aws_instance.host.id
}

output "public_ip" {
  value = aws_instance.host.public_ip
}

output "security_group_id" {
  value = aws_security_group.host.id
}

output "deploy_role_arn" {
  description = "Set as the GitHub secret AWS_DEPLOY_ROLE_ARN."
  value       = aws_iam_role.deploy.arn
}

output "status_role_arn" {
  description = "Set as the GitHub secret AWS_STATUS_ROLE_ARN."
  value       = aws_iam_role.status.arn
}
