output "broker_internal_url" {
  description = "VPC-internal URL of the CPU-TDX Key-Broker for Cloud Run TL_KEY_BROKER_URL."
  value       = "http://${google_compute_address.broker_internal.address}:8443"
}

output "broker_service_account_email" {
  description = "Service account email attached to the CPU-TDX Key-Broker VM."
  value       = google_service_account.key_broker.email
}

output "broker_instance_name" {
  description = "GCE instance name of the CPU-TDX Key-Broker."
  value       = google_compute_instance.key_broker.name
}
