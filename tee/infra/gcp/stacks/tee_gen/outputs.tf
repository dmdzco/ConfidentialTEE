output "network_name" {
  description = "VPC network name (gcp-tee-gen)."
  value       = google_compute_network.tee_gen.name
}

output "worker_subnets" {
  description = "Map of region -> IPv4-only private subnet self-link for warm-pool H100 CC VMs."
  value       = { for k, s in google_compute_subnetwork.worker : k => s.self_link }
}

output "scheduler_url" {
  description = "HTTPS endpoint of the untrusted Cloud Run scheduler."
  value       = google_cloud_run_v2_service.scheduler.uri
}

output "h100_cc_instance_templates" {
  description = "Map of GPU region -> a3-highgpu-1g Confidential Space instance template self-link the scheduler launches pool VMs from."
  value       = { for k, t in google_compute_instance_template.h100_cc : k => t.self_link }
}

output "ciphertext_buckets" {
  description = "Map of ciphertext bucket role (bundles, results, and the legacy state bucket the scheduler no longer uses) -> GCS bucket name."
  value       = { for k, b in google_storage_bucket.ciphertext : k => b.name }
}

output "worker_service_account_email" {
  description = "Service account email attached to warm-pool H100 CC VMs."
  value       = google_service_account.teegen_worker.email
}

output "scheduler_service_account_email" {
  description = "Service account email for the untrusted Cloud Run scheduler."
  value       = google_service_account.teegen_scheduler.email
}

output "cron_service_account_email" {
  description = "Service account email for the Cloud Scheduler OIDC tick job."
  value       = google_service_account.teegen_cron.email
}

output "artifact_registry_repository" {
  description = "Artifact Registry repository path for digest-pinned images."
  value       = "${google_artifact_registry_repository.tee_gen.location}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.tee_gen.repository_id}"
}

output "firestore_database" {
  description = "Id of the Firestore (Native mode) database that holds the scheduler's state (TL_FIRESTORE_DATABASE)."
  value       = google_firestore_database.scheduler.name
}

output "tick_job_name" {
  description = "Name of the Cloud Scheduler job that POSTs the scheduler's /v1/teegen/tick every minute (null when enable_tick_cron is false)."
  value       = one(google_cloud_scheduler_job.tick[*].name)
}
