resource "aws_dynamodb_table" "actions" {
  # checkov:skip=CKV_AWS_28: Records are disposable lab data with a 30-day TTL.
  # checkov:skip=CKV_AWS_119: Customer-managed KMS keys are forbidden by NFR-4; DynamoDB encrypts at rest by default.
  # checkov:skip=CKV2_AWS_16: On-demand capacity needs no auto scaling.
  name         = "shch-actions"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"

  attribute {
    name = "pk"
    type = "S"
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }

  depends_on = [aws_budgets_budget.spend, aws_budgets_budget.credits]
}

resource "aws_ssm_document" "act" {
  name            = "shch-act"
  document_type   = "Command"
  document_format = "JSON"
  target_type     = "/AWS::EC2::Instance"

  # action and paramsJson carry no allowedPattern: shch-act itself validates
  # them and logs each rejection (FR-21).
  content = jsonencode({
    schemaVersion = "2.2"
    description   = "Run one SHCH remediation action"
    parameters = {
      action     = { type = "String", interpolationType = "ENV_VAR" }
      paramsJson = { type = "String", interpolationType = "ENV_VAR" }
      target     = { type = "String", interpolationType = "ENV_VAR", allowedPattern = "^[a-z-]{1,32}$" }
      ruleId     = { type = "String", interpolationType = "ENV_VAR", allowedPattern = "^R-[0-9]{2}$" }
      actionId = {
        type              = "String"
        interpolationType = "ENV_VAR"
        allowedPattern    = "^[0-9A-HJKMNP-TV-Z]{26}$"
      }
    }
    mainSteps = [{
      action = "aws:runShellScript"
      name   = "act"
      inputs = {
        timeoutSeconds = "110"
        runCommand     = ["#!/bin/bash", "exec /usr/local/sbin/shch-act"]
      }
    }]
  })
}

data "archive_file" "remediator" {
  type        = "zip"
  source_file = "${path.module}/../lambda/remediator.py"
  output_path = "${path.module}/.terraform/remediator.zip"
}

data "aws_iam_policy_document" "assume_lambda" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lambda" {
  name               = "shch-lambda"
  assume_role_policy = data.aws_iam_policy_document.assume_lambda.json
}

data "aws_iam_policy_document" "lambda" {
  statement {
    sid       = "ReadRules"
    actions   = ["ssm:GetParameter"]
    resources = ["${local.arn_ssm}:parameter/shch/rules"]
  }

  statement {
    sid       = "SendAct"
    actions   = ["ssm:SendCommand"]
    resources = ["${local.arn_ssm}:document/${aws_ssm_document.act.name}"]
  }

  statement {
    sid       = "SendToProjectHost"
    actions   = ["ssm:SendCommand"]
    resources = ["arn:aws:ec2:${var.region}:${data.aws_caller_identity.current.account_id}:instance/*"]

    condition {
      test     = "StringEquals"
      variable = "ssm:resourceTag/Project"
      values   = ["shch"]
    }
  }

  # No resource-level scoping exists for this action (NFR-8 exemption).
  statement {
    sid       = "ReadCommandResult"
    actions   = ["ssm:GetCommandInvocation"]
    resources = ["*"]
  }

  statement {
    sid       = "ReadAlarms"
    actions   = ["cloudwatch:DescribeAlarms"]
    resources = ["arn:aws:cloudwatch:${var.region}:${data.aws_caller_identity.current.account_id}:alarm:*"]
  }

  statement {
    sid       = "WriteRecords"
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.actions.arn]
  }

  statement {
    sid       = "WriteLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.lambda.arn}:*"]
  }

  dynamic "statement" {
    for_each = aws_sns_topic.alerts
    content {
      sid       = "Notify"
      actions   = ["sns:Publish"]
      resources = [statement.value.arn]
    }
  }
}

resource "aws_iam_role_policy" "lambda" {
  name   = "shch-remediator"
  role   = aws_iam_role.lambda.id
  policy = data.aws_iam_policy_document.lambda.json
}

resource "aws_cloudwatch_log_group" "lambda" {
  # checkov:skip=CKV_AWS_158: Customer-managed KMS keys are forbidden by NFR-4.
  # checkov:skip=CKV_AWS_338: FR-15 sets 7-day retention to bound cost.
  name              = "/aws/lambda/shch-remediator"
  retention_in_days = 7

  depends_on = [aws_budgets_budget.spend, aws_budgets_budget.credits]
}

resource "aws_lambda_function" "remediator" {
  # checkov:skip=CKV_AWS_50: X-Ray adds cost; every decision is already logged and recorded.
  # checkov:skip=CKV_AWS_115: New accounts have too little concurrency to reserve any; the cooldown bounds work.
  # checkov:skip=CKV_AWS_116: The one-minute sweep replaces a dead-letter queue.
  # checkov:skip=CKV_AWS_117: It calls only AWS APIs; a VPC would need a NAT gateway or endpoints (NFR-4).
  # checkov:skip=CKV_AWS_173: Environment holds no secrets.
  # checkov:skip=CKV_AWS_272: Code signing is out of scope; code comes only from this repository.
  function_name    = "shch-remediator"
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.12"
  handler          = "remediator.handler"
  filename         = data.archive_file.remediator.output_path
  source_code_hash = data.archive_file.remediator.output_base64sha256
  timeout          = 180
  memory_size      = 128

  environment {
    variables = {
      TABLE       = aws_dynamodb_table.actions.name
      INSTANCE_ID = aws_instance.host.id
      TOPIC_ARN   = one(aws_sns_topic.alerts[*].arn)
    }
  }

  depends_on = [aws_iam_role_policy.lambda]
}

# A failed run is picked up by the next sweep, not replayed.
resource "aws_lambda_function_event_invoke_config" "remediator" {
  function_name                = aws_lambda_function.remediator.function_name
  maximum_retry_attempts       = 0
  maximum_event_age_in_seconds = 300
}

resource "aws_cloudwatch_event_rule" "alarm" {
  name        = "shch-alarm"
  description = "Detector alarms entering ALARM (FR-18)"

  event_pattern = jsonencode({
    source      = ["aws.cloudwatch"]
    detail-type = ["CloudWatch Alarm State Change"]
    detail = {
      alarmName = [for name in keys(local.detectors) : "shch-${name}"]
      state     = { value = ["ALARM"] }
    }
  })
}

resource "aws_cloudwatch_event_rule" "sweep" {
  name                = "shch-sweep"
  description         = "Recheck alarms still in ALARM (FR-35)"
  schedule_expression = "rate(1 minute)"
}

resource "aws_cloudwatch_event_target" "alarm" {
  rule = aws_cloudwatch_event_rule.alarm.name
  arn  = aws_lambda_function.remediator.arn
}

resource "aws_cloudwatch_event_target" "sweep" {
  rule  = aws_cloudwatch_event_rule.sweep.name
  arn   = aws_lambda_function.remediator.arn
  input = jsonencode({ sweep = true })
}

resource "aws_lambda_permission" "events" {
  for_each = {
    alarm = aws_cloudwatch_event_rule.alarm.arn
    sweep = aws_cloudwatch_event_rule.sweep.arn
  }

  statement_id  = "events-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediator.function_name
  principal     = "events.amazonaws.com"
  source_arn    = each.value
}

resource "aws_sns_topic" "alerts" {
  # checkov:skip=CKV_AWS_26: Messages name a detector and a time only; KMS keys are forbidden by NFR-4.
  count = var.notify_email == null ? 0 : 1
  name  = "shch-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.notify_email == null ? 0 : 1
  topic_arn = aws_sns_topic.alerts[0].arn
  protocol  = "email"
  endpoint  = var.notify_email
}
