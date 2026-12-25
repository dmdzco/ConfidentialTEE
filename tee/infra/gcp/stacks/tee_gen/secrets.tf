# The operator token lives in Secret Manager, readable by the scheduler's service account alone. It is not a plain setting of
# the Cloud Run service, which anyone who may view the service, a saved plan or the Terraform state could read.
#
# `scheduler_operator_token` is an ephemeral variable and `secret_data_wo` a write-only argument, so the token is in neither the
# plan nor the state. Terraform therefore cannot see that it changed: raise `scheduler_operator_token_version` to store a new one.

resource "google_secret_manager_secret" "operator_token" {
  project   = var.project_id
  secret_id = "tl-teegen-operator-token"

  replication {
    user_managed {
      replicas {
        location = var.region
      }
    }
  }

  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_version" "operator_token" {
  secret                 = google_secret_manager_secret.operator_token.id
  secret_data_wo         = var.scheduler_operator_token
  secret_data_wo_version = var.scheduler_operator_token_version

  # The old version is disabled, not irreversibly destroyed: to roll back, re-enable it, then move Cloud Run's traffic back.
  deletion_policy = "DISABLE"

  # A new token gets its version, and the service moves to it, before the old version is disabled.
  lifecycle {
    create_before_destroy = true
  }
}

resource "google_secret_manager_secret_iam_member" "scheduler_operator_token" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.operator_token.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.teegen_scheduler.email}"
}

# Google: a new grant typically works after 2 minutes, "potentially 7 minutes or longer". Cloud Run refuses a revision whose secret
# its account cannot read yet, and an apply that stops there is half done. The wait runs only when one of the grants is new.
resource "terraform_data" "scheduler_access_wait" {
  triggers_replace = [
    google_secret_manager_secret_iam_member.scheduler_operator_token.id,
    google_project_iam_member.scheduler_firestore_user.id,
    google_project_iam_member.scheduler_compute.id,
  ]

  provisioner "local-exec" {
    command = "sleep 420"
  }

  # The new wait is done before the old one is removed.
  lifecycle {
    create_before_destroy = true
  }
}
