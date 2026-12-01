data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"] # Canonical

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }

  filter {
    name   = "state"
    values = ["available"]
  }
}

resource "aws_instance" "host" {
  # checkov:skip=CKV_AWS_88: A public IP gives outbound access without a NAT gateway (NFR-4); the security group has no inbound rules.
  # checkov:skip=CKV_AWS_126: Detailed monitoring costs extra; detection uses logs, not instance metrics.
  ami                         = data.aws_ami.ubuntu.id
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.host.id]
  associate_public_ip_address = true
  iam_instance_profile        = aws_iam_instance_profile.host.name
  ebs_optimized               = true
  user_data                   = file("${path.module}/user_data.sh")

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type = "gp3"
    volume_size = 16
    encrypted   = true
  }

  # Standard credits cannot run up unlimited-mode CPU charges.
  credit_specification {
    cpu_credits = "standard"
  }

  volume_tags = {
    Name    = "shch-host"
    Project = "shch"
  }

  tags = { Name = "shch-host" }

  lifecycle {
    # A newer AMI must not replace a running host.
    ignore_changes = [ami]
  }

  depends_on = [
    aws_budgets_budget.spend,
    aws_budgets_budget.credits,
    aws_route_table_association.public,
    aws_vpc_security_group_egress_rule.web,
    aws_iam_role_policy_attachment.ssm_core,
    aws_iam_role_policy.instance_logs,
    aws_ssm_document.session_preferences,
  ]
}
