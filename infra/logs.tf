resource "aws_cloudwatch_log_group" "ssm_sessions" {
  # checkov:skip=CKV_AWS_158: Customer-managed KMS keys are forbidden by NFR-4; logs use CloudWatch's default encryption.
  # checkov:skip=CKV_AWS_338: FR-15 sets 7-day retention to bound cost.
  name              = "/shch/ssm-sessions"
  retention_in_days = 7

  depends_on = [aws_budgets_budget.spend, aws_budgets_budget.credits]
}

# Written by the CloudWatch agent (FR-15).
resource "aws_cloudwatch_log_group" "host" {
  # checkov:skip=CKV_AWS_158: Customer-managed KMS keys are forbidden by NFR-4; logs use CloudWatch's default encryption.
  # checkov:skip=CKV_AWS_338: FR-15 sets 7-day retention to bound cost.
  for_each = toset(["/shch/auth", "/shch/audit", "/shch/docker", "/shch/actions"])

  name              = each.value
  retention_in_days = 7

  depends_on = [aws_budgets_budget.spend, aws_budgets_budget.credits]
}

# Account-wide Session Manager preferences (FR-13). If this document already
# exists in the account, import it first (EC-16).
resource "aws_ssm_document" "session_preferences" {
  # checkov:skip=CKV_AWS_113: Session logs go to CloudWatch with default encryption; KMS keys are forbidden by NFR-4.
  # checkov:skip=CKV_AWS_112: Sessions are TLS-encrypted; the extra KMS layer is forbidden by NFR-4.
  name            = "SSM-SessionManagerRunShell"
  document_type   = "Session"
  document_format = "JSON"

  content = jsonencode({
    schemaVersion = "1.0"
    description   = "Session Manager preferences with CloudWatch logging"
    sessionType   = "Standard_Stream"
    inputs = {
      cloudWatchLogGroupName      = aws_cloudwatch_log_group.ssm_sessions.name
      cloudWatchEncryptionEnabled = false
      cloudWatchStreamingEnabled  = true
      idleSessionTimeout          = "20"
      maxSessionDuration          = "120"
    }
  })
}
