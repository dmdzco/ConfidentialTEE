# Consolidated gcp-tee-gen Terraform Stack.
#
# Self-contained deployment for Threadline's shared warm-pool H100 CC extraction
# architecture:
#   - Untrusted Cloud Run scheduler and its one-minute tick (scheduler.tf)
#   - The scheduler's Firestore database (firestore.tf)
#   - Ciphertext-only GCS buckets (storage.tf)
#   - Zero-internet-egress VPC + IPv4-only subnets (vpc_firewall.tf)
#   - a3-highgpu-1g TDX + H100 CC instance templates the scheduler launches pool VMs from (h100_cc_template.tf)
#
# Deliberately omitted (by design):
#   - ZERO always-on c3-standard-4 coordinator VMs
#   - ZERO c3-standard-8 CPU worker VMs
#   - ZERO Cloud KMS keys for user KG/state (Mac seals directly to H100 CC via HPKE)

terraform {
  required_version = ">= 1.11, < 2.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.0"
    }
  }

  backend "gcs" {
    prefix = "tee-gen"
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

data "google_project" "this" {
  project_id = var.project_id
}

locals {
  required_apis = toset([
    "artifactregistry.googleapis.com",
    "cloudscheduler.googleapis.com",
    "compute.googleapis.com",
    "confidentialcomputing.googleapis.com",
    "dns.googleapis.com",
    "firestore.googleapis.com",
    "iam.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
    "storage.googleapis.com",
  ])
}

resource "google_project_service" "apis" {
  for_each           = local.required_apis
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

resource "google_artifact_registry_repository" "tee_gen" {
  location      = var.region
  repository_id = var.artifact_registry_repo_id
  description   = "Digest-pinned container images for Threadline Infra 1 (tee-gen + untrusted scheduler)."
  format        = "DOCKER"

  depends_on = [google_project_service.apis]
}

# Service account for the a3-highgpu-1g Confidential Space pool VMs.
resource "google_service_account" "teegen_worker" {
  account_id   = "tl-teegen-worker"
  display_name = "Threadline Infra 1 Disposable H100 CC Worker"
  depends_on   = [google_project_service.apis]
}

# Service account for the untrusted Cloud Run job scheduler.
resource "google_service_account" "teegen_scheduler" {
  account_id   = "tl-teegen-scheduler"
  display_name = "Threadline Infra 1 Untrusted Cloud Run Scheduler"
  depends_on   = [google_project_service.apis]
}

# Dedicated Cloud Scheduler tick invoker SA (distinct from the worker SA).
resource "google_service_account" "teegen_cron" {
  account_id   = "tl-teegen-cron"
  display_name = "Threadline Infra 1 Cloud Scheduler Cron Invoker"
  depends_on   = [google_project_service.apis]
}

# Allow the H100 CC VM to pull digest-pinned images from Artifact Registry via Private Google Access.
resource "google_artifact_registry_repository_iam_member" "worker_reader" {
  project    = var.project_id
  location   = google_artifact_registry_repository.tee_gen.location
  repository = google_artifact_registry_repository.tee_gen.name
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${google_service_account.teegen_worker.email}"
}

# Allow the H100 CC VM to request Confidential Computing attestation tokens.
resource "google_project_iam_member" "worker_confidential_workload" {
  project = var.project_id
  role    = "roles/confidentialcomputing.workloadUser"
  member  = "serviceAccount:${google_service_account.teegen_worker.email}"
}
