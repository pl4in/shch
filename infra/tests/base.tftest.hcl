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

  assert {
    condition     = alltrue([for g in aws_cloudwatch_log_group.host : g.retention_in_days == 7])
    error_message = "Log retention must be 7 days (FR-15)."
  }

  assert {
    condition     = toset([for f in jsondecode(file("../host/cwagent.json")).logs.logs_collected.files.collect_list : f.log_group_name]) == toset(keys(aws_cloudwatch_log_group.host))
    error_message = "Every group the agent writes to must exist, and the reverse."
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

run "only_main_can_assume_deploy" {
  command = plan

  assert {
    condition = anytrue([
      for c in data.aws_iam_policy_document.assume_deploy.statement[0].condition :
      c.test == "StringEquals" && endswith(c.variable, ":sub") && c.values == tolist(["repo:pl4in@31382047/shch@1479407084:ref:refs/heads/main"])
    ])
    error_message = "The deploy role must trust only this repository's main branch (FR-5)."
  }
}

run "events_route_only_the_five_detectors" {
  command = plan

  assert {
    condition = toset(jsondecode(aws_cloudwatch_event_rule.alarm.event_pattern).detail.alarmName) == toset([
      "shch-ssh_auth_fail", "shch-container_die", "shch-container_cpu", "shch-container_unhealthy", "shch-sensitive_file_change",
    ])
    error_message = "EventBridge must route exactly the five detectors (FR-18)."
  }

  assert {
    condition     = aws_cloudwatch_metric_alarm.detector["ssh_auth_fail"].tags.Attack == "T1110.001" && aws_cloudwatch_metric_alarm.detector["sensitive_file_change"].tags.Attack == "T1098 T1548.003"
    error_message = "ATT&CK tags are required (FR-33)."
  }

  assert {
    condition     = toset(keys(local.detectors)) == toset([for r in yamldecode(file("../rules/rules.yaml")).rules : r.detector])
    error_message = "Every detector needs a rule, and the reverse."
  }
}

run "subject_rejects_wildcards" {
  command = plan

  variables {
    github_repository_subject = "pl4in@31382047/*"
  }

  expect_failures = [var.github_repository_subject]
}

run "notifications_are_optional" {
  command = plan

  assert {
    condition     = length(aws_sns_topic.alerts) == 0 && length(aws_cloudwatch_metric_alarm.agent_silent) == 0
    error_message = "Nothing is notified unless an address is set (FR-27)."
  }
}

run "notifications_can_be_enabled" {
  command = plan

  variables {
    notify_email = "alerts@example.invalid"
  }

  assert {
    condition     = length(aws_sns_topic.alerts) == 1 && length(aws_cloudwatch_metric_alarm.agent_silent) == 1
    error_message = "Setting an address must create the topic and heartbeat alarm."
  }
}
