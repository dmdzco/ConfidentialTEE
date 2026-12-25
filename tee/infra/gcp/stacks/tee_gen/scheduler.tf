# Untrusted Cloud Run scheduler (gcp-tee-gen), one small service.
#
# Runs completely outside the Confidential Computing trust boundary:
#   - Relays opaque ciphertext bundles, HPKE-sealed key releases, and sealed results.
#   - Keeps its state in Firestore (firestore.tf) and its ciphertext in the bundles and results buckets (storage.tf).
#   - Launches and deletes warm-pool a3-highgpu-1g VMs (four slots each) from the digest-pinned instance templates in
#     h100_cc_template.tf, one template per GPU zone's region, and runs the key broker's reserve/release calls for them.
#   - Has ZERO access to KMS keys or user plaintext.

locals {
  resolved_scheduler_base_url = var.scheduler_base_url != "" ? var.scheduler_base_url : "https://tl-teegen-scheduler-${data.google_project.this.number}.${var.region}.run.app"

  # TL_INSTANCE_TEMPLATES: "zone=template_self_link,..." with one entry per GPU zone. The templates are per region, so
  # zones of one region point at the same template.
  instance_templates_by_zone = [
    for z in var.gpu_zones : "${z}=${google_compute_instance_template.h100_cc[substr(z, 0, length(z) - 2)].self_link}"
  ]

  # The token part of every static client token (beta only), for the operator-token check below.
  static_client_token_values = [for pair in split(",", var.static_client_tokens) : split("=", pair)[0]]
}

# Only what tee/scheduler/launcher.py calls: insert from a template, get and delete a VM, and read an operation. Creating a
# VM needs the three set* permissions, so on its own pool VMs it could also change labels, metadata or the service account
# (Confidential Space reads its launch metadata at boot, and attestation covers the image). It cannot attach or snapshot a
# disk, or read a serial console.
resource "google_project_iam_custom_role" "scheduler_compute" {
  project     = var.project_id
  role_id     = "tlTeegenSchedulerCompute"
  title       = "Threadline graph scheduler: H100 worker lifecycle"
  description = "Create from template, read and delete tl-teegen-pool-* VMs (bound with a name condition)."
  permissions = [
    "compute.disks.create",
    "compute.instanceTemplates.get",
    "compute.instanceTemplates.useReadOnly",
    "compute.instances.create",
    "compute.instances.delete",
    "compute.instances.get",
    "compute.instances.setLabels",
    "compute.instances.setMetadata",
    "compute.instances.setServiceAccount",
    "compute.subnetworks.use",
    "compute.zoneOperations.get",
  ]
}

# VMs and boot disks only if named tl-teegen-pool-* (Settings.vm_name_prefix), and only the worker subnets by exact name:
# the key broker's VM, disk and subnet are also named tl-teegen-*. Templates and operations pass (no other type is in the role).
resource "google_project_iam_member" "scheduler_compute" {
  project = var.project_id
  role    = google_project_iam_custom_role.scheduler_compute.id
  member  = "serviceAccount:${google_service_account.teegen_scheduler.email}"

  condition {
    title       = "tl-teegen-vms-only"
    description = "Only pool worker VMs, their boot disks and the worker subnets"
    expression = join(" || ", concat([
      "(resource.type != \"compute.googleapis.com/Instance\" && resource.type != \"compute.googleapis.com/Disk\" && resource.type != \"compute.googleapis.com/Subnetwork\")",
      "resource.name.extract(\"/instances/{name}\").startsWith(\"tl-teegen-pool-\")",
      "resource.name.extract(\"/disks/{name}\").startsWith(\"tl-teegen-pool-\")",
      ], [
      for s in google_compute_subnetwork.worker : "resource.name.extract(\"/subnetworks/{name}\") == \"${s.name}\""
    ]))
  }

  # Adding or changing a GPU region changes the condition, which replaces the grant. The new one is created, and has had its
  # wait (secrets.tf), before the old one goes.
  lifecycle {
    create_before_destroy = true
  }
}

# Allow scheduler SA to attach ONLY the tl-teegen-worker SA to launched VMs.
resource "google_service_account_iam_member" "scheduler_act_as_worker" {
  service_account_id = google_service_account.teegen_worker.name
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${google_service_account.teegen_scheduler.email}"
}

resource "google_cloud_run_v2_service" "scheduler" {
  name                = "tl-teegen-scheduler"
  location            = var.region
  ingress             = var.scheduler_ingress
  deletion_protection = var.cloud_run_deletion_protection

  template {
    service_account                  = google_service_account.teegen_scheduler.email
    timeout                          = "300s"
    max_instance_request_concurrency = var.scheduler_max_instance_request_concurrency

    scaling {
      min_instance_count = 0
      max_instance_count = 10
    }

    vpc_access {
      egress = "PRIVATE_RANGES_ONLY"
      network_interfaces {
        network    = google_compute_network.tee_gen.name
        subnetwork = google_compute_subnetwork.scheduler.name
      }
    }

    containers {
      image = var.scheduler_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "2"
          memory = "2Gi"
        }
      }

      # ---- Sharing and fleet: what Settings (tee/scheduler/config.py) reads from the environment ----
      env {
        name  = "TL_ROLLING_SHARING"
        value = var.rolling_sharing ? "1" : "0"
      }
      env {
        name  = "TL_SLOTS_PER_WORKER"
        value = tostring(var.slots_per_worker)
      }
      env {
        name  = "TL_MEMBERS_PER_GENERATION"
        value = tostring(var.members_per_generation)
      }
      env {
        name  = "TL_MAX_WORKERS"
        value = tostring(var.max_workers)
      }
      env {
        name  = "TL_WORKER_MAX_RUN_SECONDS"
        value = tostring(var.max_run_seconds)
      }
      env {
        name  = "TL_WORKER_DRAIN_HEADROOM_SECONDS"
        value = tostring(var.worker_drain_headroom_seconds)
      }
      env {
        name  = "TL_WORKER_ADMISSION_WINDOW_SECONDS"
        value = tostring(var.worker_admission_window_seconds)
      }
      env {
        name  = "TL_WORKER_IDLE_TIMEOUT_SECONDS"
        value = tostring(var.worker_idle_timeout_seconds)
      }
      env {
        name  = "TL_WORKER_HEARTBEAT_TIMEOUT_SECONDS"
        value = tostring(var.worker_heartbeat_timeout_seconds)
      }
      env {
        name  = "TL_GCP_PROJECT_ID"
        value = var.project_id
      }
      env {
        name  = "TL_GPU_ZONES"
        value = join(",", var.gpu_zones)
      }
      env {
        name  = "TL_INSTANCE_TEMPLATES"
        value = join(",", local.instance_templates_by_zone)
      }
      env {
        name  = "TL_FLEX_START_WAIT_SECONDS"
        value = var.provisioning_model == "FLEX_START" ? tostring(var.flex_start_wait_seconds) : "0"
      }

      # ---- Client limits ----
      env {
        name  = "TL_MAX_ACTIVE_JOBS_PER_ACCOUNT"
        value = tostring(var.max_active_jobs_per_account)
      }
      env {
        name  = "TL_MAX_JOBS_PER_ACCOUNT_PER_DAY"
        value = tostring(var.max_jobs_per_account_per_day)
      }
      env {
        name  = "TL_MAX_QUEUED_JOBS"
        value = tostring(var.max_queued_jobs)
      }
      env {
        name  = "TL_MAX_RESULT_BYTES"
        value = tostring(var.max_result_bytes)
      }

      # ---- Background updates: not set at all while the feature is off ----
      dynamic "env" {
        for_each = var.update_weekdays == "" ? [] : [1]
        content {
          name  = "TL_UPDATE_WEEKDAYS"
          value = var.update_weekdays
        }
      }
      dynamic "env" {
        for_each = var.update_weekdays == "" ? [] : [1]
        content {
          name  = "TL_UPDATE_HOUR_UTC"
          value = tostring(var.update_hour_utc)
        }
      }
      dynamic "env" {
        for_each = var.update_weekdays == "" ? [] : [1]
        content {
          name  = "TL_MAX_QUEUED_UPDATES"
          value = tostring(var.max_queued_updates)
        }
      }

      # ---- Peers and identity ----
      env {
        name  = "TL_SCHEDULER_BASE_URL"
        value = local.resolved_scheduler_base_url
      }
      # Key-Broker trust boundary: Cloud Run reaches the always-on CPU-TDX Key-Broker
      # strictly over the VPC-internal private subnet (e.g. http://10.87.0.2:8443 via
      # vpc_access PRIVATE_RANGES_ONLY; the broker VM has no external IP and its
      # firewall allows :8443 solely from the scheduler subnet).
      # A relay token (TL_KEY_BROKER_RELAY_TOKEN) is optional and this stack sets none. A
      # deployment that uses one must give the scheduler and the Key-Broker the same value.
      env {
        name  = "TL_KEY_BROKER_URL"
        value = var.key_broker_url
      }
      env {
        name  = "TL_BROKER_RELEASE_JSON"
        value = var.broker_release_json
      }
      env {
        name  = "TL_BROKER_RELEASE_REKOR_JSON"
        value = var.broker_release_rekor_json
      }
      env {
        name  = "TL_WORKER_SERVICE_ACCOUNT"
        value = google_service_account.teegen_worker.email
      }
      env {
        name  = "TL_WORKER_SERVICE_ACCOUNT_ID"
        value = google_service_account.teegen_worker.unique_id
      }
      env {
        name  = "TL_CRON_INVOKER_SA"
        value = google_service_account.teegen_cron.email
      }
      env {
        name = "TL_SCHEDULER_OPERATOR_TOKEN"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.operator_token.secret_id
            version = google_secret_manager_secret_version.operator_token.version
          }
        }
      }

      # ---- State and ciphertext ----
      env {
        name  = "TL_FIRESTORE_DATABASE"
        value = google_firestore_database.scheduler.name
      }
      env {
        name  = "TL_FIRESTORE_PREFIX"
        value = var.firestore_collection_prefix
      }
      env {
        name  = "TL_BUNDLES_BUCKET"
        value = google_storage_bucket.ciphertext["bundles"].name
      }
      env {
        name  = "TL_RESULTS_BUCKET"
        value = google_storage_bucket.ciphertext["results"].name
      }

      # ---- Client authentication: hosted EdDSA JWTs, or (beta only) fixed tokens ----
      env {
        name  = "TL_CLIENT_JWKS_URL"
        value = var.client_jwks_url
      }
      env {
        name  = "TL_CLIENT_JWT_ISSUER"
        value = var.client_jwt_issuer
      }
      env {
        name  = "TL_CLIENT_JWT_AUDIENCE"
        value = var.client_jwt_audience
      }
      # Beta only: present only while allow_static_client_tokens_dev is true, and a precondition below
      # refuses static_client_tokens without it. With the switch on, the scheduler uses these tokens instead of the JWTs.
      dynamic "env" {
        for_each = var.allow_static_client_tokens_dev ? [1] : []
        content {
          name  = "TL_ALLOW_STATIC_CLIENT_TOKENS_DEV"
          value = "1"
        }
      }
      dynamic "env" {
        for_each = var.allow_static_client_tokens_dev ? [1] : []
        content {
          name  = "TL_STATIC_CLIENT_TOKENS"
          value = var.static_client_tokens
        }
      }

      startup_probe {
        http_get {
          path = "/healthz"
          port = 8080
        }
        initial_delay_seconds = 2
        period_seconds        = 5
        timeout_seconds       = 5
        failure_threshold     = 6
      }

      liveness_probe {
        http_get {
          path = "/healthz"
          port = 8080
        }
        period_seconds    = 30
        timeout_seconds   = 5
        failure_threshold = 3
      }
    }
  }

  lifecycle {
    precondition {
      condition     = can(regex(local.image_re, var.scheduler_image))
      error_message = "scheduler_image must be an Artifact Registry image pinned with @sha256:<64 hex>."
    }
    precondition {
      condition     = !var.require_client_jwt || (var.client_jwks_url != "" && var.client_jwt_issuer != "" && var.client_jwt_audience != "")
      error_message = "client_jwks_url, client_jwt_issuer, and client_jwt_audience must all be set in production."
    }
    precondition {
      condition     = var.require_client_jwt || var.allow_static_client_tokens_dev
      error_message = "require_client_jwt = false leaves static client tokens as the only client credential: it needs allow_static_client_tokens_dev = true."
    }
    precondition {
      condition     = var.static_client_tokens == "" || var.allow_static_client_tokens_dev
      error_message = "static_client_tokens is accepted only with allow_static_client_tokens_dev = true (beta and dev only; production clients present hosted EdDSA JWTs)."
    }
    precondition {
      condition     = !var.allow_static_client_tokens_dev || can(regex("^[^=,]+=[^=,]+(,[^=,]+=[^=,]+)*$", var.static_client_tokens))
      error_message = "allow_static_client_tokens_dev needs static_client_tokens as comma-separated token=account pairs: they are then the only client credential."
    }
    # Both checks are here and not on the variable: a failed variable check quotes the line of the var file, token included.
    precondition {
      condition     = var.scheduler_operator_token != ""
      error_message = "scheduler_operator_token must be set for operator routes."
    }
    precondition {
      condition     = var.scheduler_operator_token == "" || !contains(local.static_client_token_values, var.scheduler_operator_token)
      error_message = "scheduler_operator_token must be distinct from every static client token."
    }
    precondition {
      condition     = var.key_broker_url == "" || (can(jsondecode(var.broker_release_json).signatures) && can(jsondecode(var.broker_release_rekor_json)))
      error_message = "key_broker_url needs broker_release_json and broker_release_rekor_json: workers refuse a broker they cannot check against its signed release."
    }
    precondition {
      condition     = var.worker_drain_headroom_seconds + 3600 <= var.max_run_seconds
      error_message = "worker_drain_headroom_seconds + 3600 must not exceed max_run_seconds: a warm-pool VM admits jobs only while it has more than the headroom of life left."
    }
    precondition {
      condition     = !var.rolling_sharing || var.slots_per_worker == 4
      error_message = "rolling_sharing needs exactly four slots per worker (slots_per_worker = 4)."
    }
    precondition {
      condition     = !var.rolling_sharing || var.members_per_generation == 0 || var.members_per_generation == 16
      error_message = "rolling_sharing requires members_per_generation to be 0 (consent ceiling) or 16."
    }
    # When Cloud Run refuses a revision, the old one keeps serving but Terraform records the new one. Without this check the next
    # plan would only delete the templates and the grant that the serving revision still uses.
    postcondition {
      condition     = try(self.terminal_condition[0].state, "") == "CONDITION_SUCCEEDED"
      error_message = "Cloud Run did not make the newest revision of the scheduler ready: the previous one still serves. Read the revision's error before another apply."
    }
  }

  depends_on = [
    google_project_service.apis,
    terraform_data.scheduler_access_wait,
  ]
}

# Allow the warm-pool H100 CC VMs to invoke the Cloud Run scheduler over Private Google Access.
resource "google_cloud_run_v2_service_iam_member" "worker_invoker" {
  project  = var.project_id
  location = google_cloud_run_v2_service.scheduler.location
  name     = google_cloud_run_v2_service.scheduler.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.teegen_worker.email}"
}

# Allow the dedicated Cloud Scheduler tick SA to invoke the Cloud Run scheduler via OIDC.
resource "google_cloud_run_v2_service_iam_member" "cron_invoker" {
  project  = var.project_id
  location = google_cloud_run_v2_service.scheduler.location
  name     = google_cloud_run_v2_service.scheduler.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.teegen_cron.email}"
}

# Optional allUsers invoker so Mac clients can reach Cloud Run HTTPS using app-layer EdDSA JWT auth.
resource "google_cloud_run_v2_service_iam_member" "public_invoker" {
  count    = var.scheduler_allow_unauthenticated ? 1 : 0
  project  = var.project_id
  location = google_cloud_run_v2_service.scheduler.location
  name     = google_cloud_run_v2_service.scheduler.name
  role     = "roles/run.invoker"
  member   = "allUsers"
}

# The tick: POST /v1/teegen/tick once a minute. It re-drives anything left pending (launches, deletions, broker
# calls), expires jobs and grants, and reaps lost workers. The scheduler also launches inline right after a park and
# deletes inline after a worker shutdown, so the tick is the backstop. The OIDC token comes from the dedicated cron
# service account and its audience is the scheduler base URL, the only audience the scheduler accepts.
resource "google_cloud_scheduler_job" "tick" {
  count       = var.enable_tick_cron ? 1 : 0
  name        = "tl-teegen-tick"
  region      = var.region
  description = "Every-minute reconcile tick of the Threadline graph scheduler."
  schedule    = var.tick_cron_schedule
  time_zone   = "Etc/UTC"

  # As long as the service's request timeout; the default (180s) gives up on a tick that is still running.
  attempt_deadline = "300s"

  http_target {
    http_method = "POST"
    uri         = "${trimsuffix(local.resolved_scheduler_base_url, "/")}/v1/teegen/tick"
    oidc_token {
      service_account_email = google_service_account.teegen_cron.email
      audience              = trimsuffix(local.resolved_scheduler_base_url, "/")
    }
  }

  depends_on = [
    google_project_service.apis,
    google_cloud_run_v2_service.scheduler,
    google_cloud_run_v2_service_iam_member.cron_invoker,
  ]
}
