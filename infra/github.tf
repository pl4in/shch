resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

# GitHub's immutable subject format carries the numeric owner and repository IDs,
# so a recycled account or repository name cannot match (FR-5).
locals {
  github_main_subject = "repo:${var.github_repository_subject}:ref:refs/heads/main"
}

data "aws_iam_policy_document" "assume_deploy" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = [local.github_main_subject]
    }
  }
}

resource "aws_iam_role" "deploy" {
  name                 = "shch-gha-deploy"
  assume_role_policy   = data.aws_iam_policy_document.assume_deploy.json
  max_session_duration = 3600
}

locals {
  arn_ssm = "arn:aws:ssm:${var.region}:${data.aws_caller_identity.current.account_id}"
}

# Exactly the permissions listed in NFR-8.
data "aws_iam_policy_document" "deploy" {
  statement {
    sid     = "SendDocuments"
    actions = ["ssm:SendCommand"]
    resources = [
      "${local.arn_ssm}:document/${aws_ssm_document.install.name}",
      "${local.arn_ssm}:document/${aws_ssm_document.deploy.name}",
    ]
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
    sid       = "ReadParameters"
    actions   = ["ssm:GetParameter"]
    resources = ["${local.arn_ssm}:parameter/shch/*"]
  }

  statement {
    sid     = "WriteParameters"
    actions = ["ssm:PutParameter"]
    resources = [
      "${local.arn_ssm}:parameter/shch/rules",
      "${local.arn_ssm}:parameter/shch/app/current_digest",
      "${local.arn_ssm}:parameter/shch/app/prev_digest",
    ]
  }
}

resource "aws_iam_role_policy" "deploy" {
  name   = "shch-deploy"
  role   = aws_iam_role.deploy.id
  policy = data.aws_iam_policy_document.deploy.json
}

# Read-only role for the status page (FR-30).
data "aws_iam_policy_document" "assume_status" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    # Deploying to Pages uses the github-pages environment, which changes the
    # subject; the environment only accepts deployments from main.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repository_subject}:environment:github-pages"]
    }
  }
}

resource "aws_iam_role" "status" {
  name                 = "shch-gha-status"
  assume_role_policy   = data.aws_iam_policy_document.assume_status.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "status" {
  statement {
    sid       = "ReadRecords"
    actions   = ["dynamodb:Scan"]
    resources = [aws_dynamodb_table.actions.arn]
  }

  statement {
    sid       = "ReadAlarms"
    actions   = ["cloudwatch:DescribeAlarms"]
    resources = ["arn:aws:cloudwatch:${var.region}:${data.aws_caller_identity.current.account_id}:alarm:shch-*"]
  }

  # No resource-level scoping exists for this action (NFR-8 exemption).
  statement {
    sid       = "ReadMetrics"
    actions   = ["cloudwatch:GetMetricData"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "status" {
  name   = "shch-status"
  role   = aws_iam_role.status.id
  policy = data.aws_iam_policy_document.status.json
}
