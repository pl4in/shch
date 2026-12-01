# Runs against a mocked provider, so it needs no AWS account.
mock_provider "aws" {
  mock_data "aws_availability_zones" {
    defaults = { names = ["ap-south-1a"] }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "000000000000" }
  }
}

variables {
  alert_email = "alerts@example.invalid"
}

run "no_inbound_by_default" {
  command = plan

  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.ssh_lab) == 0
    error_message = "The default configuration must have zero inbound rules (NFR-2)."
  }
}

run "host_is_hardened" {
  command = plan

  assert {
    condition     = aws_instance.host.metadata_options[0].http_tokens == "required" && aws_instance.host.metadata_options[0].http_put_response_hop_limit == 1
    error_message = "IMDSv2 with hop limit 1 is required (FR-9)."
  }

  assert {
    condition     = aws_instance.host.root_block_device[0].encrypted
    error_message = "The root volume must be encrypted (FR-9)."
  }

  assert {
    condition     = aws_cloudwatch_log_group.ssm_sessions.retention_in_days == 7
    error_message = "Log retention must be 7 days (FR-15)."
  }
}

run "lab_opens_one_address_on_ssh" {
  command = plan

  variables {
    ssh_lab_cidr = "203.0.113.7/32"
  }

  assert {
    condition = (
      length(aws_vpc_security_group_ingress_rule.ssh_lab) == 1 &&
      aws_vpc_security_group_ingress_rule.ssh_lab[0].cidr_ipv4 == "203.0.113.7/32" &&
      aws_vpc_security_group_ingress_rule.ssh_lab[0].from_port == 22 &&
      aws_vpc_security_group_ingress_rule.ssh_lab[0].to_port == 22
    )
    error_message = "The lab must open exactly TCP 22 from one /32 (FR-10)."
  }
}

run "lab_rejects_a_range" {
  command = plan

  variables {
    ssh_lab_cidr = "203.0.113.0/24"
  }

  expect_failures = [var.ssh_lab_cidr]
}

run "lab_rejects_the_internet" {
  command = plan

  variables {
    ssh_lab_cidr = "0.0.0.0/0"
  }

  expect_failures = [var.ssh_lab_cidr]
}
