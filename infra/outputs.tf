output "instance_id" {
  value = aws_instance.host.id
}

output "public_ip" {
  value = aws_instance.host.public_ip
}

output "security_group_id" {
  value = aws_security_group.host.id
}
