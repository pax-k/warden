variable "name" {
  type    = string
  default = "warden-pilot"
}

variable "plan" {
  description = "Public catalog SKU."
  type        = string
  default     = "g-2vcpu-8gb"
}

variable "region" {
  type    = string
  default = "bucharest-ro"
}

variable "image" {
  description = "An image the warden packages support: debian-12, ubuntu-22.04 or ubuntu-24.04."
  type        = string
  default     = "ubuntu-24.04"
}

variable "ssh_public_key" {
  type = string
}

variable "never_touch" {
  description = "Management, monitoring and bastion ranges warden must never ban, comma-separated. Nobody is logged in at first boot, so init cannot find your session."
  type        = string
  # Spliced into the shell script: addresses, CIDRs and commas only.
  validation {
    condition     = can(regex("^[0-9A-Fa-f.:/, ]*$", var.never_touch))
    error_message = "never_touch holds addresses and CIDRs separated by commas."
  }
}

variable "warden_version" {
  description = "Release to install, e.g. 0.4.0; empty installs the latest."
  type        = string
  default     = ""
  validation {
    condition     = can(regex("^(v?[0-9]+[.][0-9]+[.][0-9]+([~+-][0-9A-Za-z.~+-]*)?)?$", var.warden_version))
    error_message = "warden_version is a release such as 0.4.0, or empty."
  }
}

variable "webhook_url" {
  description = "Optional alerts webhook. It ends up in the state file and in user-data."
  type        = string
  default     = ""
  sensitive   = true
  # Spliced into the shell script inside double quotes.
  validation {
    condition     = !can(regex("[\"$`\\\\\n]", var.webhook_url))
    error_message = "webhook_url may not contain quotes, $, backticks, backslashes or newlines."
  }
}

variable "analyst" {
  description = "off writes the LLM analyst off; empty leaves it on, idle until a key is set."
  type        = string
  default     = ""
  validation {
    condition     = contains(["", "off", "anthropic"], var.analyst)
    error_message = "analyst is \"\", \"anthropic\" or \"off\"."
  }
}
