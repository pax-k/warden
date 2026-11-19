output "ipv4" {
  value = rarecloud_server.warden.ipv4
}

output "check" {
  description = "Run this once the VM is up: it should end in 'bans work here'."
  value       = "ssh root@${rarecloud_server.warden.ipv4} warden doctor"
}
