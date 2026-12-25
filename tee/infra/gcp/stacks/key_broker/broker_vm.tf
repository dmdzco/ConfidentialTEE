# Single tiny always-on Intel TDX Confidential Space VM holding parked keys in RAM.

resource "terraform_data" "broker_image_reference" {
  input = var.broker_image
}

resource "google_compute_instance" "key_broker" {
  name         = "tl-teegen-key-broker"
  zone         = var.zone
  machine_type = var.machine_type

  boot_disk {
    initialize_params {
      image = "projects/confidential-space-images/global/images/${var.confidential_space_image}"
      size  = var.boot_disk_size_gb
      type  = "pd-balanced"
    }
    auto_delete = true
  }

  # Internal static IP only — ZERO external IP (no access_config).
  network_interface {
    subnetwork = google_compute_subnetwork.broker.id
    network_ip = google_compute_address.broker_internal.address
  }

  confidential_instance_config {
    confidential_instance_type = "TDX"
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  # TDX VMs do not support live migration; restart cleanly after host maintenance.
  scheduling {
    provisioning_model  = "STANDARD"
    automatic_restart   = true
    on_host_maintenance = "TERMINATE"
  }

  service_account {
    email  = google_service_account.key_broker.email
    scopes = ["cloud-platform"]
  }

  metadata = {
    tee-image-reference          = var.broker_image
    tee-restart-policy           = "Always"
    tee-container-log-redirect   = "false"
    tee-monitoring-memory-enable = "false"
    serial-port-enable           = "FALSE"
    block-project-ssh-keys       = "TRUE"
    enable-oslogin               = "FALSE"
  }

  labels = {
    "tl-role"                = "key-broker"
    "tl-cs-min-version"      = "261100"
    "tl-cc-mode"             = "tdx-cpu"
    "tl-log-redirect-policy" = "never"
    "tl-egress-policy"       = "pga-only"
  }

  lifecycle {
    replace_triggered_by = [terraform_data.broker_image_reference]

    precondition {
      condition     = can(regex(local.image_re, var.broker_image))
      error_message = "broker_image must be an Artifact Registry image pinned with @sha256:<64 hex>."
    }
  }
}
