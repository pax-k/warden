# One RareCloud Cloud VM with warden installed at first boot, behind a
# provider firewall that keeps the default 22/80/443 rules. Written against
# the RareCloudio/rarecloud provider 0.6.0 (checked 2026-11-19); `terraform
# validate` passes, `apply` waits for RareCloud access.
#
#   export RARECLOUD_TOKEN=...
#   terraform init && terraform apply -var 'ssh_public_key=...' -var 'never_touch=203.0.113.0/24'
#
# The provider keeps user_data in the state file as plain text, and any
# process on the VM can read it from the metadata service: don't put the
# Anthropic key in it on shared hosts (see docs/rarecloud-pilot.md).

terraform {
  required_version = ">= 1.0"
  required_providers {
    rarecloud = {
      source  = "RareCloudio/rarecloud"
      version = "~> 0.6.0"
    }
  }
}

provider "rarecloud" {
  # Reads RARECLOUD_TOKEN from the environment.
}

locals {
  # The bootstrap script, with its settings block filled in. It installs
  # warden in dry-run and never enables enforcement.
  user_data = replace(replace(replace(replace(
    file("${path.module}/../warden-bootstrap.sh"),
    "WARDEN_NEVER_TOUCH=\"\"", "WARDEN_NEVER_TOUCH=\"${var.never_touch}\""),
    "WARDEN_VERSION=\"\"", "WARDEN_VERSION=\"${var.warden_version}\""),
    "WARDEN_WEBHOOK_URL=\"\"", "WARDEN_WEBHOOK_URL=\"${var.webhook_url}\""),
  "WARDEN_ANALYST=\"\"", "WARDEN_ANALYST=\"${var.analyst}\"")
}

resource "rarecloud_server" "warden" {
  name           = var.name
  plan           = var.plan
  region         = var.region
  image          = var.image
  ssh_public_key = var.ssh_public_key
  user_data      = local.user_data
  tags           = ["warden"]
}

resource "rarecloud_firewall" "warden" {
  name = "${var.name}-firewall"

  inbound_rule = [
    { protocol = "tcp", port_range_min = 22, port_range_max = 22, remote_cidr = "0.0.0.0/0", description = "ssh" },
    { protocol = "tcp", port_range_min = 80, port_range_max = 80, remote_cidr = "0.0.0.0/0", description = "http" },
    { protocol = "tcp", port_range_min = 443, port_range_max = 443, remote_cidr = "0.0.0.0/0", description = "https" },
  ]

  attached_server_ids = [rarecloud_server.warden.id]
}
