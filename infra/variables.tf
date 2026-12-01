variable "region" {
  description = "AWS region for the stack."
  type        = string
  default     = "ap-south-1"
}

variable "alert_email" {
  description = "Address for budget alerts. Set it in terraform.tfvars, which is not committed."
  type        = string
  sensitive   = true

  validation {
    condition     = can(regex("^[^@[:space:]]+@[^@[:space:]]+$", var.alert_email))
    error_message = "alert_email must be an email address."
  }
}

variable "ssh_lab_cidr" {
  description = "Attack source for SSH simulations, as a single /32. Null means no inbound access at all (FR-10)."
  type        = string
  default     = null

  validation {
    condition = var.ssh_lab_cidr == null ? true : (
      can(cidrnetmask(var.ssh_lab_cidr)) && endswith(var.ssh_lab_cidr, "/32") && var.ssh_lab_cidr != "0.0.0.0/32"
    )
    error_message = "ssh_lab_cidr must be a single IPv4 address with /32."
  }
}

variable "github_repository" {
  description = "Repository that host files are installed from, as owner/name."
  type        = string
  default     = "pl4in/shch"
}

variable "github_repository_subject" {
  description = "Repository in GitHub's immutable OIDC subject form, owner@id/name@id."
  type        = string
  default     = "pl4in@31382047/shch@1479407084"

  validation {
    condition     = can(regex("^[A-Za-z0-9-]+@[0-9]+/[A-Za-z0-9._-]+@[0-9]+$", var.github_repository_subject))
    error_message = "Use owner@id/name@id with no wildcards."
  }
}

variable "app_image" {
  description = "App image without tag or digest."
  type        = string
  default     = "ghcr.io/pl4in/shch-app"
}

variable "notify_email" {
  description = "Optional address for alert_only notifications. Null means log only (FR-27)."
  type        = string
  default     = null
  sensitive   = true
}
