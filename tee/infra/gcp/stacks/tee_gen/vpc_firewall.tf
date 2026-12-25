# Zero-internet-egress VPC and IPv4-only subnets (gcp-tee-gen).
#
# Security invariants:
#   1. All subnets are strictly IPv4-only (stack_type = "IPV4_ONLY") with
#      Private Google Access enabled.
#   2. H100 CC worker VMs have NO external IP and NO Cloud NAT.
#   3. tl-deny-egress (priority 65000) blocks 0.0.0.0/0 for the GPU worker SA.
#   4. tl-google-apis (priority 1000) permits ONLY TCP 80 and 443 to Private Google
#      Access VIPs (199.36.153.8/30) for GCS, Artifact Registry, Confidential
#      Computing attestation, and Cloud Run internal/private endpoints.
#   5. ZERO 0.0.0.0/0:443 egress rule exists for the GPU VM.

locals {
  gpu_regions    = distinct([for z in var.gpu_zones : substr(z, 0, length(z) - 2)])
  subnet_regions = toset(distinct(concat([var.region], local.gpu_regions)))

  # Deterministic non-overlapping /24 IPv4 CIDRs per region.
  known_worker_cidrs = {
    "us-central1"  = "10.81.0.0/24"
    "us-east5"     = "10.82.0.0/24"
    "europe-west4" = "10.83.0.0/24"
    "us-west1"     = "10.84.0.0/24"
  }

  private_google_ips = [
    "199.36.153.8",
    "199.36.153.9",
    "199.36.153.10",
    "199.36.153.11",
  ]
}

resource "google_compute_network" "tee_gen" {
  name                    = "tl-teegen"
  auto_create_subnetworks = false
  routing_mode            = "REGIONAL"
  depends_on              = [google_project_service.apis]
}

resource "google_compute_subnetwork" "worker" {
  for_each                 = local.subnet_regions
  name                     = "tl-teegen-${each.key}"
  network                  = google_compute_network.tee_gen.id
  region                   = each.key
  ip_cidr_range            = lookup(local.known_worker_cidrs, each.key, "10.89.0.0/24")
  stack_type               = "IPV4_ONLY"
  private_ip_google_access = true
}

resource "google_compute_subnetwork" "scheduler" {
  name                     = "tl-teegen-sched-${var.region}"
  network                  = google_compute_network.tee_gen.id
  region                   = var.region
  ip_cidr_range            = "10.88.0.0/24"
  stack_type               = "IPV4_ONLY"
  private_ip_google_access = true
}

# Route Private Google Access VIP range to the default internet gateway (required by GCP PGA).
resource "google_compute_route" "google_apis" {
  name             = "tl-teegen-google-apis"
  network          = google_compute_network.tee_gen.name
  dest_range       = "199.36.153.8/30"
  next_hop_gateway = "default-internet-gateway"
  priority         = 100
}

# Private DNS zone mapping *.googleapis.com to private.googleapis.com (199.36.153.8/30).
resource "google_dns_managed_zone" "googleapis_private" {
  name        = "tl-teegen-googleapis"
  dns_name    = "googleapis.com."
  description = "Private Google Access DNS for Infra 1 zero-egress H100 CC VMs."
  visibility  = "private"

  private_visibility_config {
    networks {
      network_url = google_compute_network.tee_gen.id
    }
  }

  depends_on = [google_project_service.apis]
}

resource "google_dns_record_set" "googleapis_private_a" {
  name         = "private.googleapis.com."
  managed_zone = google_dns_managed_zone.googleapis_private.name
  type         = "A"
  ttl          = 300
  rrdatas      = local.private_google_ips
}

resource "google_dns_record_set" "googleapis_wildcard_cname" {
  name         = "*.googleapis.com."
  managed_zone = google_dns_managed_zone.googleapis_private.name
  type         = "CNAME"
  ttl          = 300
  rrdatas      = ["private.googleapis.com."]
}

# Private DNS zone mapping *.pkg.dev (Artifact Registry) to private.googleapis.com.
resource "google_dns_managed_zone" "pkg_dev_private" {
  name        = "tl-teegen-pkg-dev"
  dns_name    = "pkg.dev."
  description = "Private Google Access DNS for Artifact Registry image pulls."
  visibility  = "private"

  private_visibility_config {
    networks {
      network_url = google_compute_network.tee_gen.id
    }
  }

  depends_on = [google_project_service.apis]
}

resource "google_dns_record_set" "pkg_dev_wildcard_cname" {
  name         = "*.pkg.dev."
  managed_zone = google_dns_managed_zone.pkg_dev_private.name
  type         = "CNAME"
  ttl          = 300
  rrdatas      = ["private.googleapis.com."]
}

# Private DNS zone mapping gcr.io and *.gcr.io (COS GPU driver installer) to private.googleapis.com.
resource "google_dns_managed_zone" "gcr_io_private" {
  name        = "tl-teegen-gcr-io"
  dns_name    = "gcr.io."
  description = "Private Google Access DNS for GCR GPU installer & legacy container pulls."
  visibility  = "private"

  private_visibility_config {
    networks {
      network_url = google_compute_network.tee_gen.id
    }
  }

  depends_on = [google_project_service.apis]
}

resource "google_dns_record_set" "gcr_io_apex_a" {
  name         = "gcr.io."
  managed_zone = google_dns_managed_zone.gcr_io_private.name
  type         = "A"
  ttl          = 300
  rrdatas      = local.private_google_ips
}

resource "google_dns_record_set" "gcr_io_wildcard_cname" {
  name         = "*.gcr.io."
  managed_zone = google_dns_managed_zone.gcr_io_private.name
  type         = "CNAME"
  ttl          = 300
  rrdatas      = ["private.googleapis.com."]
}

# Private DNS zone mapping *.run.app (Cloud Run scheduler) to private.googleapis.com.
resource "google_dns_managed_zone" "run_app_private" {
  name        = "tl-teegen-run-app"
  dns_name    = "run.app."
  description = "Private Google Access DNS for Cloud Run scheduler access from zero-egress H100 CC VMs."
  visibility  = "private"

  private_visibility_config {
    networks {
      network_url = google_compute_network.tee_gen.id
    }
  }

  depends_on = [google_project_service.apis]
}

resource "google_dns_record_set" "run_app_wildcard_cname" {
  name         = "*.run.app."
  managed_zone = google_dns_managed_zone.run_app_private.name
  type         = "CNAME"
  ttl          = 300
  rrdatas      = ["private.googleapis.com."]
}

# Default-deny ALL egress from disposable H100 CC worker VMs.
resource "google_compute_firewall" "deny_egress" {
  name                    = "tl-deny-egress"
  network                 = google_compute_network.tee_gen.name
  direction               = "EGRESS"
  priority                = 65000
  destination_ranges      = ["0.0.0.0/0"]
  target_service_accounts = [google_service_account.teegen_worker.email]

  deny {
    protocol = "all"
  }
}

# Allow ONLY tcp/80 and tcp/443 to Private Google Access VIPs (199.36.153.8/30).
# Port 80 is needed strictly for Confidential Space Private CA HTTP AIA (ca.crt) fetch
# on storage.googleapis.com; zero 0.0.0.0/0 egress is permitted from the GPU VM.
resource "google_compute_firewall" "google_apis" {
  name                    = "tl-google-apis"
  network                 = google_compute_network.tee_gen.name
  direction               = "EGRESS"
  priority                = 1000
  destination_ranges      = ["199.36.153.8/30"]
  target_service_accounts = [google_service_account.teegen_worker.email]

  allow {
    protocol = "tcp"
    ports    = ["80", "443"]
  }
}

# Block all inbound traffic to disposable H100 CC worker VMs (no SSH, no IAP, no ingress).
resource "google_compute_firewall" "deny_ingress" {
  name                    = "tl-deny-ingress"
  network                 = google_compute_network.tee_gen.name
  direction               = "INGRESS"
  priority                = 65000
  source_ranges           = ["0.0.0.0/0"]
  target_service_accounts = [google_service_account.teegen_worker.email]

  deny {
    protocol = "all"
  }
}
