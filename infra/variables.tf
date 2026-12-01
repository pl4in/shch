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
