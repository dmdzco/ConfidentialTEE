variable "project_id" {
  type        = string
  description = "GCP project ID hosting the Threadline key-broker stack."
}

variable "region" {
  type        = string
  default     = "us-central1"
  description = "GCP region where tl-teegen VPC and Cloud Run scheduler run."
}

variable "zone" {
  type        = string
  default     = "us-central1-a"
  description = "GCP zone supporting Intel TDX c3-standard-4."
}

variable "network_name" {
  type        = string
  default     = "tl-teegen"
  description = "Existing VPC network created by stacks/tee_gen/."
}

variable "broker_subnet_cidr" {
  type        = string
  default     = "10.87.0.0/28"
  description = "IPv4-only /28 subnet CIDR for the internal CPU-TDX Key-Broker VM."
}

variable "scheduler_subnet_cidr" {
  type        = string
  default     = "10.88.0.0/24"
  description = "Cloud Run scheduler VPC Direct Egress CIDR permitted to connect to Key-Broker :8443."
}

variable "machine_type" {
  type        = string
  default     = "c3-standard-4"
  description = "Smallest GCP C3 Intel TDX confidential machine type (4 vCPU, 16 GB RAM)."

  validation {
    condition     = startswith(var.machine_type, "c3-")
    error_message = "machine_type must be a C3 series machine supporting Intel TDX."
  }
}

variable "boot_disk_size_gb" {
  type        = number
  default     = 30
  description = "Boot disk size (GB) for the slim Key-Broker container image."

  validation {
    condition     = var.boot_disk_size_gb >= 20 && var.boot_disk_size_gb <= 100
    error_message = "boot_disk_size_gb must be between 20 and 100 GB."
  }
}

variable "confidential_space_image" {
  type        = string
  default     = "confidential-space-261100"
  description = "Pinned Confidential Space STABLE image (>= 261100)."

  validation {
    condition     = can(regex("^confidential-space-[0-9]{6,}", var.confidential_space_image))
    error_message = "confidential_space_image must be a pinned Confidential Space image."
  }
}

variable "artifact_registry_repo_id" {
  type        = string
  default     = "threadline-teegen"
  description = "Artifact Registry Docker repository ID."
}

variable "broker_image" {
  type        = string
  description = "Digest-pinned Artifact Registry image for the CPU-TDX Key-Broker (@sha256:<64 hex>)."

  validation {
    condition     = can(regex("^[a-z0-9-]+-docker\\.pkg\\.dev/[a-z0-9-]+/[a-z0-9-]+/[a-z0-9/_-]+@sha256:[0-9a-f]{64}$", var.broker_image))
    error_message = "broker_image must be pinned with @sha256:<64 hex>."
  }
}
