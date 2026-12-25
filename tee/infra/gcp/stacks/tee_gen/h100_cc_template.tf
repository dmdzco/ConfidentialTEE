# a3-highgpu-1g (Intel TDX + NVIDIA H100 80GB CC) instance template, one per GPU region. The scheduler launches its
# multi-slot confidential worker VMs from it, one by name per launch, and deletes them when the pool drains. (The resource keeps its
# original "disposable" wording: changing its description or labels would replace the template.)
#
# Key invariants:
#   - Zero always-on coordinator or CPU worker VMs.
#   - Every pool VM is ephemeral: deleted on drain, on exit or at max_run_seconds.
#   - Digest-pinned tee-image-reference (@sha256:...) enforced via precondition.
#   - Confidential Space >= 261100 with TDX + H100 CC launch policy labels.
#   - tee-install-gpu-driver = "true", tee-restart-policy = "Never",
#     tee-container-log-redirect = "false", automatic_restart = false,
#     instance_termination_action = "DELETE".
#   - No external IP (no access_config); relies solely on tl-deny-egress +
#     tl-google-apis (199.36.153.8/30).

locals {
  boot_image = "projects/confidential-space-images/global/images/${var.confidential_space_image}"
  image_re   = "^[a-z0-9-]+-docker\\.pkg\\.dev/[a-z0-9-]+/[a-z0-9-]+/[a-z0-9/_-]+@sha256:[0-9a-f]{64}$"

  # Confidential Space 261100+ hardened launch policy metadata.
  cs_launcher_metadata = {
    tee-image-reference          = var.tee_gen_image
    tee-install-gpu-driver       = "true"
    tee-restart-policy           = "Never"
    tee-container-log-redirect   = "false"
    tee-monitoring-memory-enable = "false"
    serial-port-enable           = "FALSE"
    block-project-ssh-keys       = "TRUE"
    enable-oslogin               = "FALSE"
    tl-artifacts-gcs-prefix      = local.artifacts_gcs_prefix # where the worker reads its closed artifacts (storage.tf)
  }

  # CS 261100 launch policy labels attached to every disposable H100 CC VM.
  cs_launch_policy_labels = {
    "tl-role"                = "tee-gen"
    "tl-disposable"          = "true"
    "tl-cs-min-version"      = "261100"
    "tl-cc-mode"             = "tdx-h100-cc"
    "tl-log-redirect-policy" = "never"
    "tl-egress-policy"       = "pga-only"
  }
}

resource "google_compute_instance_template" "h100_cc" {
  for_each     = toset(local.gpu_regions)
  name_prefix  = "tl-teegen-h100-${each.key}-"
  description  = "Disposable 1-job a3-highgpu-1g Confidential Space TDX + H100 CC worker (${each.key})."
  machine_type = "a3-highgpu-1g"
  labels       = local.cs_launch_policy_labels

  disk {
    source_image = local.boot_image
    disk_size_gb = var.boot_disk_size_gb
    disk_type    = var.boot_disk_type
    boot         = true
    auto_delete  = true
  }

  guest_accelerator {
    type  = "nvidia-h100-80gb"
    count = 1
  }

  # IPv4-only private subnet, NO external IP (no access_config).
  network_interface {
    subnetwork = google_compute_subnetwork.worker[each.key].id
  }

  confidential_instance_config {
    confidential_instance_type = "TDX"
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  scheduling {
    provisioning_model          = var.provisioning_model
    preemptible                 = var.provisioning_model == "SPOT"
    automatic_restart           = false
    on_host_maintenance         = "TERMINATE"
    instance_termination_action = "DELETE"
    max_run_duration {
      seconds = var.max_run_seconds
    }
  }

  dynamic "reservation_affinity" {
    for_each = var.provisioning_model == "FLEX_START" ? [1] : []
    content {
      type = "NO_RESERVATION"
    }
  }

  service_account {
    email  = google_service_account.teegen_worker.email
    scopes = ["cloud-platform"]
  }

  metadata = local.cs_launcher_metadata

  lifecycle {
    create_before_destroy = true

    precondition {
      condition     = can(regex(local.image_re, var.tee_gen_image))
      error_message = "tee_gen_image must be an Artifact Registry image pinned with @sha256:<64 hex>."
    }
  }
}
