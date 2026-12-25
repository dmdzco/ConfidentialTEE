# The scheduler's state: one small Firestore document per job, batch, worker and account, in a Native-mode
# database in the stack's region. The scheduler is untrusted, so the documents hold opaque ids, ciphertext references and
# operational metadata only; user plaintext and keys never reach it.
#
# The database is a dedicated named one. The service account gets roles/datastore.user (read and write documents, no database
# administration) on this database only: the role can be granted on a project alone, so a condition names the database.

resource "google_firestore_database" "scheduler" {
  project     = var.project_id
  name        = var.firestore_database_id
  location_id = var.region
  type        = "FIRESTORE_NATIVE"

  # Production keeps delete protection on and only abandons the database if the stack is destroyed. The beta turns the
  # protection off so its teardown deletes the database too.
  delete_protection_state = var.firestore_deletion_protection ? "DELETE_PROTECTION_ENABLED" : "DELETE_PROTECTION_DISABLED"
  deletion_policy         = var.firestore_deletion_protection ? "ABANDON" : "DELETE"

  depends_on = [google_project_service.apis]
}

resource "google_project_iam_member" "scheduler_firestore_user" {
  project = var.project_id
  role    = "roles/datastore.user"
  member  = "serviceAccount:${google_service_account.teegen_scheduler.email}"

  condition {
    title       = "tl-teegen-scheduler-db-only"
    description = "Only the scheduler's own Firestore database"
    expression  = "resource.name == \"projects/${var.project_id}/databases/${google_firestore_database.scheduler.name}\""
  }

  # A new condition replaces the grant. The new one is created, and has had its wait (secrets.tf), before the old one goes:
  # the running scheduler would otherwise have no database for minutes.
  lifecycle {
    create_before_destroy = true
  }
}

# Retention: the service stamps every document except the fleet record with `ttl_at` (tee/scheduler/store.py), and
# Firestore deletes it after that time. The field is not indexed, as Firestore advises for timestamps.
resource "google_firestore_field" "ttl" {
  for_each   = toset(["jobs", "requests", "workers", "batches", "accounts"])
  project    = var.project_id
  database   = google_firestore_database.scheduler.name
  collection = "${var.firestore_collection_prefix}${each.key}"
  field      = "ttl_at"

  ttl_config {}
  index_config {}
}
