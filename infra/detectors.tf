# One metric filter and one alarm per detector (FR-17).
locals {
  detectors = {
    ssh_auth_fail = {
      group   = "/shch/auth", threshold = 5, period = 60, attack = "T1110.001"
      pattern = "?\"Invalid user\" ?\"not allowed because not listed in AllowUsers\""
    }
    container_die = {
      group   = "/shch/docker", threshold = 3, period = 300, attack = null
      pattern = "{ $.event = \"die\" }"
    }
    container_cpu = {
      group   = "/shch/docker", threshold = 3, period = 60, attack = null
      pattern = "{ $.event = \"cpu\" && $.cpuPctOfLimit > 80 }"
    }
    container_unhealthy = {
      group   = "/shch/docker", threshold = 1, period = 60, attack = null
      pattern = "{ $.event = \"health_status\" && $.status = \"unhealthy\" }"
    }
    sensitive_file_change = {
      group = "/shch/audit", threshold = 1, period = 60, attack = "T1098 T1548.003"
      # Loading the rules themselves logs the key too, as CONFIG_CHANGE.
      pattern = "\"key=\\\"shch_sensitive\\\"\" -\"type=CONFIG_CHANGE\""
    }
  }
}

resource "aws_cloudwatch_log_metric_filter" "detector" {
  for_each = local.detectors

  name           = "shch-${each.key}"
  log_group_name = aws_cloudwatch_log_group.host[each.value.group].name
  pattern        = each.value.pattern

  metric_transformation {
    namespace = "SHCH"
    name      = each.key
    value     = "1"
    # Without zeros between events the metric has gaps, and CloudWatch then
    # keeps an alarm on by looking back at old datapoints.
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "detector" {
  # checkov:skip=CKV_AWS_319: The response is the EventBridge rule, not an alarm action.
  for_each = local.detectors

  alarm_name          = "shch-${each.key}"
  alarm_description   = "SHCH detector ${each.key}"
  namespace           = "SHCH"
  metric_name         = aws_cloudwatch_log_metric_filter.detector[each.key].metric_transformation[0].name
  statistic           = "Sum"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  threshold           = each.value.threshold
  period              = each.value.period
  evaluation_periods  = 1
  datapoints_to_alarm = 1
  treat_missing_data  = "notBreaching"

  tags = each.value.attack == null ? {} : { Attack = each.value.attack }
}

# Status page and dashboard data (FR-38).
resource "aws_cloudwatch_log_metric_filter" "status" {
  for_each = {
    app_healthy      = { pattern = "{ $.event = \"heartbeat\" }", value = "$.appHealthy" }
    cpu_pct_of_limit = { pattern = "{ $.event = \"cpu\" }", value = "$.cpuPctOfLimit" }
  }

  name           = "shch-${each.key}"
  log_group_name = aws_cloudwatch_log_group.host["/shch/docker"].name
  pattern        = each.value.pattern

  metric_transformation {
    namespace = "SHCH"
    name      = each.key
    value     = each.value.value
  }
}

# Optional: needs an address to notify (EC-3).
resource "aws_cloudwatch_metric_alarm" "agent_silent" {
  count = var.notify_email == null ? 0 : 1

  alarm_name          = "shch-agent_silent"
  alarm_description   = "No heartbeat from the host for 5 minutes"
  namespace           = "SHCH"
  metric_name         = aws_cloudwatch_log_metric_filter.status["app_healthy"].metric_transformation[0].name
  statistic           = "SampleCount"
  comparison_operator = "LessThanThreshold"
  threshold           = 1
  period              = 300
  evaluation_periods  = 1
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.alerts[0].arn]
}

resource "aws_cloudwatch_dashboard" "main" {
  dashboard_name = "shch"

  dashboard_body = jsonencode({
    widgets = [
      {
        type = "alarm", x = 0, y = 0, width = 24, height = 4
        properties = {
          title  = "Detectors"
          alarms = [for a in aws_cloudwatch_metric_alarm.detector : a.arn]
        }
      },
      {
        type = "metric", x = 0, y = 4, width = 12, height = 7
        properties = {
          title   = "Container CPU (% of limit)", region = var.region, period = 60, stat = "Average"
          metrics = [["SHCH", "cpu_pct_of_limit"]]
        }
      },
      {
        type = "log", x = 12, y = 4, width = 12, height = 7
        properties = {
          title = "Actions per rule", region = var.region, view = "bar"
          query = "SOURCE '${aws_cloudwatch_log_group.host["/shch/actions"].name}' | filter result != 'rejected' | stats count() by ruleId"
        }
      },
    ]
  })
}
