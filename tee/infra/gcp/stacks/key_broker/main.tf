# Always-On CPU-TDX Key-Broker Terraform Stack (add-on to gcp-tee-gen).
#
# Provisions:
#   - 1 tiny c3-standard-4 (4 vCPU, 16 GB RAM) Intel TDX Confidential Space VM
#   - Zero external IP, static internal IP inside tl-teegen VPC
#   - Zero KMS keys (parked user DEKs live strictly in hardware-encrypted TDX RAM)
#   - PGA-only egress (199.36.153.8/30), ingress strictly from Cloud Run scheduler subnet:8443

terraform {
  required_version = ">= 1.10, < 2.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.0"
    }
  }

  backend "gcs" {
    prefix = "tee-gen-key-broker"
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

locals {
  image_re = "^[a-z0-9-]+-docker\\.pkg\\.dev/[a-z0-9-]+/[a-z0-9-]+/[a-z0-9/_-]+@sha256:[0-9a-f]{64}$"
}

resource "google_service_account" "key_broker" {
  account_id   = "tl-key-broker"
  display_name = "Threadline CPU-TDX Key-Broker"
}

# Allow Key-Broker to pull its digest-pinned image from Artifact Registry via PGA.
resource "google_artifact_registry_repository_iam_member" "broker_reader" {
  project    = var.project_id
  location   = var.region
  repository = var.artifact_registry_repo_id
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${google_service_account.key_broker.email}"
}

# Allow Key-Broker to request Confidential Space attestation tokens via teeserver.sock.
resource "google_project_iam_member" "broker_confidential_workload" {
  project = var.project_id
  role    = "roles/confidentialcomputing.workloadUser"
  member  = "serviceAccount:${google_service_account.key_broker.email}"
}
