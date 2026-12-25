# GCS buckets (gcp-tee-gen): three ciphertext-only buckets, and the read-only artifacts bucket at the end.
#
# Every object stored in the ciphertext buckets is already client- or enclave-encrypted
# opaque ciphertext. There are ZERO Cloud KMS keys for user KG/state: the Mac
# seals input DEKs directly to the attested H100 CC VM's ephemeral X25519 key
# via HPKE, and the H100 CC VM seals outputs directly back to the Mac.
#
# Soft delete is disabled (retention_duration_seconds = 0) so deleted ephemeral
# bundles and single-consumption key-release envelopes are purged immediately.
#
# The scheduler uses two of the three: bundles and results. Its state lives in
# Firestore (firestore.tf). The "state" bucket belonged to the old scheduler and is no longer
# passed to the service; it stays here, with its data and lifecycle rules, so applying this
# change destroys nothing. Remove it (and its IAM binding below) in a later change, once the
# old scheduler's data has been checked and is no longer needed.

locals {
  ciphertext_buckets = {
    bundles = {
      age_days           = var.ephemeral_object_ttl_days
      age_prefixes       = []
      noncurrent_days    = 1
      versioning_enabled = false
    }
    results = {
      age_days           = var.results_ttl_days
      age_prefixes       = []
      noncurrent_days    = 30
      versioning_enabled = true
    }
    state = {
      # LEGACY (old scheduler, see the header): kept until a later removal.
      # The age rules are scoped to these prefixes: objects outside them (entitlements/)
      # are never deleted by bucket age rules.
      age_days = var.state_metadata_ttl_days
      age_prefixes = [
        "jobs/",
        "batches/",
        "active_jobs/",
        "active_batches/",
        "locks/",
        "slots/",
        "quotas/",
        "idempotency/",
        "workers/",
        "active_workers/",
        "worker_heartbeats/",
        "fleet/",
        "ledger/",
      ]
      noncurrent_days    = 1
      versioning_enabled = false
    }
  }
}

resource "google_storage_bucket" "ciphertext" {
  for_each                    = local.ciphertext_buckets
  name                        = "${var.project_id}-tl-teegen-${each.key}"
  location                    = var.region
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = var.bucket_force_destroy

  versioning {
    enabled = each.value.versioning_enabled
  }

  soft_delete_policy {
    retention_duration_seconds = 0
  }

  dynamic "lifecycle_rule" {
    for_each = each.value.age_days == null ? [] : [each.value.age_days]
    content {
      condition {
        age            = lifecycle_rule.value
        matches_prefix = length(each.value.age_prefixes) > 0 ? each.value.age_prefixes : null
      }
      action {
        type = "Delete"
      }
    }
  }

  # Keep the ARCHIVED lifecycle rule unconditional on all buckets so pre-existing
  # noncurrent versions on ephemeral buckets are still purged after versioning is disabled.
  lifecycle_rule {
    condition {
      days_since_noncurrent_time = each.value.noncurrent_days
      with_state                 = "ARCHIVED"
    }
    action {
      type = "Delete"
    }
  }

  depends_on = [google_project_service.apis]
}

# Untrusted scheduler manages opaque ciphertext objects in the bundles and results buckets. The binding on the
# legacy state bucket stays with the bucket and goes with it.
resource "google_storage_bucket_iam_member" "scheduler_object_user" {
  for_each = google_storage_bucket.ciphertext
  bucket   = each.value.name
  role     = "roles/storage.objectUser"
  member   = "serviceAccount:${google_service_account.teegen_scheduler.email}"
}

# Least privilege on results, step 1 of 2: the scheduler only creates and reads there (lifecycle rules do the deleting).
# These two grants sit beside objectUser above, so the serving revision never loses access during the rollout.
# Step 2, a later commit: check live that an upload with if_generation_match=0 onto an existing results object returns 412,
# not 403, for an identity that holds these two roles and no objectUser (the scheduler's own account still holds it, so a
# try as that account proves nothing). If it does, take results out of scheduler_object_user; if 403, keep objectUser.
resource "google_storage_bucket_iam_member" "scheduler_results_creator" {
  bucket = google_storage_bucket.ciphertext["results"].name
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${google_service_account.teegen_scheduler.email}"
}

resource "google_storage_bucket_iam_member" "scheduler_results_viewer" {
  bucket = google_storage_bucket.ciphertext["results"].name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.teegen_scheduler.email}"
}

# ---- Closed artifacts of the worker (read-only) --------------------------------------------------------------------------
# The worker image is built from open source. The files that stay closed are in this bucket, and the worker reads them at boot
# from the prefix in its tl-artifacts-gcs-prefix metadata. No user data is ever stored here. This is the worker account's only
# bucket grant: it reads objects here and has no access at all to the ciphertext buckets above.
#
# The beta names a bucket that already exists and outlives its teardown (artifacts_bucket_name), so the stack neither creates
# nor destroys that one.

locals {
  create_artifacts_bucket = var.artifacts_bucket_name == ""
  artifacts_bucket_name   = local.create_artifacts_bucket ? "${var.project_id}-tl-teegen-artifacts" : var.artifacts_bucket_name
  artifacts_gcs_prefix    = var.artifacts_bucket_prefix == "" ? "gs://${local.artifacts_bucket_name}" : "gs://${local.artifacts_bucket_name}/${var.artifacts_bucket_prefix}"
}

resource "google_storage_bucket" "artifacts" {
  count                       = local.create_artifacts_bucket ? 1 : 0
  name                        = "${var.project_id}-tl-teegen-artifacts"
  location                    = var.region
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = var.bucket_force_destroy

  versioning {
    enabled = false
  }

  soft_delete_policy {
    retention_duration_seconds = 0
  }

  depends_on = [google_project_service.apis]
}

resource "google_storage_bucket_iam_member" "worker_artifacts_viewer" {
  bucket = local.create_artifacts_bucket ? google_storage_bucket.artifacts[0].name : var.artifacts_bucket_name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.teegen_worker.email}"
}
