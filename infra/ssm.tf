# Values after creation belong to the deploy workflow; Terraform owns the
# parameters so that destroy removes them (FR-31).
resource "aws_ssm_parameter" "pipeline" {
  # checkov:skip=CKV2_AWS_34: Holds public rules and image digests, not secrets.
  for_each = toset(["/shch/rules", "/shch/app/current_digest", "/shch/app/prev_digest"])

  name  = each.value
  type  = "String"
  value = "none"

  lifecycle {
    ignore_changes = [value]
  }
}

resource "aws_ssm_parameter" "instance_id" {
  # checkov:skip=CKV2_AWS_34: An instance ID is not a secret; workflows mask it in logs.
  name  = "/shch/instance_id"
  type  = "String"
  value = aws_instance.host.id
}

resource "aws_ssm_document" "install" {
  name            = "shch-install"
  document_type   = "Command"
  document_format = "JSON"
  target_type     = "/AWS::EC2::Instance"

  content = jsonencode({
    schemaVersion = "2.2"
    description   = "Install host files from a pinned commit of the project repository"
    parameters = {
      commit = {
        type              = "String"
        description       = "Full commit SHA"
        allowedPattern    = "^[0-9a-f]{40}$"
        interpolationType = "ENV_VAR"
      }
    }
    mainSteps = [{
      action = "aws:runShellScript"
      name   = "install"
      inputs = {
        timeoutSeconds = "600"
        runCommand     = split("\n", templatefile("${path.module}/ssm/install.sh.tftpl", { repository = var.github_repository }))
      }
    }]
  })
}

resource "aws_ssm_document" "deploy" {
  name            = "shch-deploy"
  document_type   = "Command"
  document_format = "JSON"
  target_type     = "/AWS::EC2::Instance"

  content = jsonencode({
    schemaVersion = "2.2"
    description   = "Deploy the app image by digest and smoke-test it"
    parameters = {
      digest = {
        type              = "String"
        description       = "Image digest"
        allowedPattern    = "^sha256:[0-9a-f]{64}$"
        interpolationType = "ENV_VAR"
      }
    }
    mainSteps = [{
      action = "aws:runShellScript"
      name   = "deploy"
      inputs = {
        timeoutSeconds = "600"
        runCommand     = split("\n", templatefile("${path.module}/ssm/deploy.sh.tftpl", { image = var.app_image }))
      }
    }]
  })
}

resource "aws_ssm_document" "reset" {
  name            = "shch-reset"
  document_type   = "Command"
  document_format = "JSON"
  target_type     = "/AWS::EC2::Instance"

  content = jsonencode({
    schemaVersion = "2.2"
    description   = "Return the host to a known state between simulations"
    parameters = {
      digest = {
        type              = "String"
        description       = "Image digest"
        allowedPattern    = "^sha256:[0-9a-f]{64}$"
        interpolationType = "ENV_VAR"
      }
    }
    mainSteps = [{
      action = "aws:runShellScript"
      name   = "reset"
      inputs = {
        timeoutSeconds = "300"
        runCommand     = split("\n", templatefile("${path.module}/ssm/reset.sh.tftpl", { image = var.app_image }))
      }
    }]
  })
}
