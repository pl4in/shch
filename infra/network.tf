resource "aws_vpc" "main" {
  # checkov:skip=CKV2_AWS_11: Flow logs add ingestion cost; detection is host-log driven and there is no inbound access by default.
  cidr_block           = "10.20.0.0/24"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "shch" }

  # Nothing exists before the budget alerts (FR-32).
  depends_on = [aws_budgets_budget.spend, aws_budgets_budget.credits]
}

# Strips all rules from the VPC's default group so nothing can rely on it.
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.main.id
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "shch" }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.20.0.0/26"
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = false
  tags                    = { Name = "shch-public" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }

  tags = { Name = "shch-public" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

# Zones that actually offer t3.micro.
data "aws_ec2_instance_type_offerings" "host" {
  location_type = "availability-zone"

  filter {
    name   = "instance-type"
    values = ["t3.micro"]
  }
}

data "aws_availability_zones" "available" {
  state = "available"

  filter {
    name   = "zone-name"
    values = data.aws_ec2_instance_type_offerings.host.locations
  }
}

resource "aws_security_group" "host" {
  name        = "shch-host"
  description = "SHCH host: no inbound by default, web egress only"
  vpc_id      = aws_vpc.main.id
  tags        = { Name = "shch-host" }
}

# Package mirrors, GHCR and AWS APIs. DNS and time use AWS link-local services,
# which security groups do not filter.
resource "aws_vpc_security_group_egress_rule" "web" {
  for_each = toset(["80", "443"])

  security_group_id = aws_security_group.host.id
  description       = "Outbound TCP ${each.value}"
  ip_protocol       = "tcp"
  from_port         = tonumber(each.value)
  to_port           = tonumber(each.value)
  cidr_ipv4         = "0.0.0.0/0"
}

# Exists only during SSH simulations (FR-10).
resource "aws_vpc_security_group_ingress_rule" "ssh_lab" {
  count = var.ssh_lab_cidr == null ? 0 : 1

  security_group_id = aws_security_group.host.id
  description       = "SSH simulation source"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = var.ssh_lab_cidr
}
