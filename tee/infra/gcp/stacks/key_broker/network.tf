# Internal-only IPv4 subnet and zero-internet firewall rules for Key-Broker VM.

data "google_compute_network" "tee_gen" {
  name    = var.network_name
  project = var.project_id
}

resource "google_compute_subnetwork" "broker" {
  name                     = "tl-teegen-broker-${var.region}"
  network                  = data.google_compute_network.tee_gen.id
  region                   = var.region
  ip_cidr_range            = var.broker_subnet_cidr
  stack_type               = "IPV4_ONLY"
  private_ip_google_access = true
}

resource "google_compute_address" "broker_internal" {
  name         = "tl-key-broker-internal"
  subnetwork   = google_compute_subnetwork.broker.id
  address_type = "INTERNAL"
  region       = var.region
}

# Deny all general egress from Key-Broker VM.
resource "google_compute_firewall" "broker_deny_egress" {
  name                    = "tl-broker-deny-egress"
  network                 = data.google_compute_network.tee_gen.name
  direction               = "EGRESS"
  priority                = 65000
  destination_ranges      = ["0.0.0.0/0"]
  target_service_accounts = [google_service_account.key_broker.email]

  deny {
    protocol = "all"
  }
}

# Permit Key-Broker to reach ONLY Private Google Access VIPs (AR pull, CS attestation, Google JWKS).
resource "google_compute_firewall" "broker_google_apis" {
  name                    = "tl-broker-google-apis"
  network                 = data.google_compute_network.tee_gen.name
  direction               = "EGRESS"
  priority                = 1000
  destination_ranges      = ["199.36.153.8/30"]
  target_service_accounts = [google_service_account.key_broker.email]

  allow {
    protocol = "tcp"
    ports    = ["80", "443"]
  }
}

# Deny all ingress by default.
resource "google_compute_firewall" "broker_deny_ingress" {
  name                    = "tl-broker-deny-ingress"
  network                 = data.google_compute_network.tee_gen.name
  direction               = "INGRESS"
  priority                = 65000
  source_ranges           = ["0.0.0.0/0"]
  target_service_accounts = [google_service_account.key_broker.email]

  deny {
    protocol = "all"
  }
}

# Permit ONLY the Cloud Run scheduler VPC Direct Egress subnet to reach Key-Broker port 8443.
resource "google_compute_firewall" "broker_allow_scheduler_ingress" {
  name                    = "tl-broker-allow-scheduler"
  network                 = data.google_compute_network.tee_gen.name
  direction               = "INGRESS"
  priority                = 1000
  source_ranges           = [var.scheduler_subnet_cidr]
  target_service_accounts = [google_service_account.key_broker.email]

  allow {
    protocol = "tcp"
    ports    = ["8443"]
  }
}
