variable "project_id" {
  type        = string
  description = "GCP project ID hosting the Threadline gcp-tee-gen stack."
}

variable "region" {
  type        = string
  default     = "us-central1"
  description = "Primary GCP region for Cloud Run scheduler, GCS buckets, and Artifact Registry."
}

variable "gpu_zones" {
  type        = list(string)
  default     = ["us-central1-a"]
  description = "GCP zones with a3-highgpu-1g (TDX + H100 CC) capacity."

  validation {
    condition     = length(var.gpu_zones) >= 1
    error_message = "At least one GPU zone must be configured."
  }
}

variable "artifact_registry_repo_id" {
  type        = string
  default     = "threadline-teegen"
  description = "Artifact Registry Docker repository ID."
}

variable "confidential_space_image" {
  type        = string
  default     = "confidential-space-261100"
  description = "Pinned Confidential Space STABLE image name (>= 261100 required for TDX + H100 CC launch policy)."

  validation {
    condition     = can(regex("^confidential-space-[0-9]{6,}", var.confidential_space_image))
    error_message = "confidential_space_image must be a pinned Confidential Space image name (e.g. confidential-space-261100)."
  }
}

variable "tee_gen_image" {
  type        = string
  description = "Digest-pinned Artifact Registry image for the H100 CC extraction worker (must end with @sha256:<64 hex>)."

  validation {
    condition     = can(regex("^[a-z0-9-]+-docker\\.pkg\\.dev/[a-z0-9-]+/[a-z0-9-]+/[a-z0-9/_-]+@sha256:[0-9a-f]{64}$", var.tee_gen_image))
    error_message = "tee_gen_image must be an Artifact Registry reference pinned to an immutable @sha256 digest."
  }
}

variable "scheduler_image" {
  type        = string
  description = "Digest-pinned Artifact Registry image for the untrusted Cloud Run scheduler (must end with @sha256:<64 hex>)."

  validation {
    condition     = can(regex("^[a-z0-9-]+-docker\\.pkg\\.dev/[a-z0-9-]+/[a-z0-9-]+/[a-z0-9/_-]+@sha256:[0-9a-f]{64}$", var.scheduler_image))
    error_message = "scheduler_image must be an Artifact Registry reference pinned to an immutable @sha256 digest."
  }
}

variable "provisioning_model" {
  type        = string
  default     = "FLEX_START"
  description = "GCE provisioning model for disposable a3-highgpu-1g VMs (FLEX_START, STANDARD, or SPOT)."

  validation {
    condition     = contains(["STANDARD", "SPOT", "FLEX_START"], var.provisioning_model)
    error_message = "provisioning_model must be one of STANDARD, SPOT, or FLEX_START."
  }
}

variable "flex_start_wait_seconds" {
  type        = number
  default     = 300
  description = "Queue window in seconds for FLEX_START VM allocation (0 to disable queueing, or 90..1200 to fit within the 1800s Key-Broker reservation lease)."

  validation {
    condition     = var.flex_start_wait_seconds == 0 || (var.flex_start_wait_seconds >= 90 && var.flex_start_wait_seconds <= 1200)
    error_message = "flex_start_wait_seconds must be 0 or between 90 and 1200."
  }
}

variable "boot_disk_size_gb" {
  type        = number
  default     = 200
  description = "Boot disk size (GB) for the disposable H100 CC VM (holds runtime image layers + downloaded model weights)."

  validation {
    condition     = var.boot_disk_size_gb >= 200
    error_message = "boot_disk_size_gb must be at least 200 GB."
  }
}

variable "boot_disk_type" {
  type        = string
  default     = "pd-ssd"
  description = "Boot disk type for disposable H100 CC VMs (pd-ssd recommended to accelerate ~35 GB container unpack)."

  validation {
    condition     = contains(["pd-balanced", "pd-ssd", "hyperdisk-balanced"], var.boot_disk_type)
    error_message = "boot_disk_type must be pd-balanced, pd-ssd, or hyperdisk-balanced."
  }
}

variable "max_run_seconds" {
  type        = number
  default     = 86400
  description = "Hard ceiling (seconds) on the life of a warm-pool H100 CC VM: GCE deletes it at that age (TL_WORKER_MAX_RUN_SECONDS, the instance template's max_run_duration). Default 24 h; Google allows a flex-start VM up to 7 days (604800). It does not change any job budget: a pool job runs until the VM's deadline minus the seal margin."

  validation {
    condition     = var.max_run_seconds >= 300 && var.max_run_seconds <= 604800
    error_message = "max_run_seconds must be between 300 and 604800 seconds."
  }
}

variable "max_result_bytes" {
  type        = number
  default     = 536870912
  description = "Maximum opaque sealed result payload size accepted by the scheduler (default 512 MiB, matching BrokeredJobClient.swift)."

  validation {
    condition     = var.max_result_bytes >= 1048576
    error_message = "max_result_bytes must be at least 1 MiB (1048576 bytes)."
  }
}

variable "scheduler_ingress" {
  type        = string
  default     = "INGRESS_TRAFFIC_ALL"
  description = "Cloud Run ingress policy for the untrusted scheduler (Mac clients connect over HTTPS)."
}

variable "scheduler_operator_token" {
  type        = string
  default     = ""
  sensitive   = true
  ephemeral   = true
  description = "Operator bearer token (TL_SCHEDULER_OPERATOR_TOKEN) for POST /v1/teegen/broker/policy and GET /v1/teegen/broker/health; it is also accepted on POST /v1/teegen/tick. Must differ from every static client token. Stored in Secret Manager (secrets.tf) and kept out of the plan and the state, so applying a saved plan needs it again."
}

variable "scheduler_operator_token_version" {
  type        = number
  default     = 1
  description = "Raise this number together with a new scheduler_operator_token: Terraform cannot see that the token itself changed."
}

variable "client_jwks_url" {
  type        = string
  default     = ""
  description = "Pinned HTTPS JWKS URL (Ed25519 OKP keys) for verifying hosted kg:tee-generate client EdDSA JWTs (TL_CLIENT_JWKS_URL)."
}

variable "client_jwt_issuer" {
  type        = string
  default     = ""
  description = "Expected iss claim for hosted kg:tee-generate client JWTs (TL_CLIENT_JWT_ISSUER, e.g. https://auth.example.com)."
}

variable "client_jwt_audience" {
  type        = string
  default     = ""
  description = "Exact scalar aud claim for hosted kg:tee-generate client JWTs (TL_CLIENT_JWT_AUDIENCE, e.g. https://scheduler.example.com)."
}

variable "scheduler_max_instance_request_concurrency" {
  type        = number
  default     = 16
  description = "Cloud Run v2 max concurrent requests per scheduler container instance."

  validation {
    condition     = var.scheduler_max_instance_request_concurrency >= 1 && var.scheduler_max_instance_request_concurrency <= 80
    error_message = "scheduler_max_instance_request_concurrency must be between 1 and 80."
  }
}

variable "scheduler_allow_unauthenticated" {
  type        = bool
  default     = false
  description = "When true, grants roles/run.invoker to allUsers so Mac clients can hit Cloud Run HTTPS with app-layer bearer auth without GCP IAM login."
}

variable "scheduler_base_url" {
  type        = string
  default     = ""
  description = "Optional explicit HTTPS base URL for the Cloud Run scheduler (TL_SCHEDULER_BASE_URL, where workers and the tick job reach it); defaults to the deterministic Cloud Run v2 service URL."
}

variable "ephemeral_object_ttl_days" {
  type        = number
  default     = 7
  description = "Lifecycle TTL (days) for ephemeral ciphertext input bundles."
}

variable "results_ttl_days" {
  type        = number
  default     = 30
  description = "Lifecycle TTL (days) for sealed result artifacts (410 result_expired once purged). The scheduler itself fixes the result lifetime at 30 days (RESULT_TTL_SECONDS), so keep the default."

  validation {
    condition     = var.results_ttl_days >= 7 && var.results_ttl_days <= 365
    error_message = "results_ttl_days must be between 7 and 365."
  }
}

variable "state_metadata_ttl_days" {
  type        = number
  default     = 30
  description = "LEGACY. Prefix-scoped lifecycle TTL (days) of the old scheduler's state bucket. The scheduler keeps its state in Firestore and no longer gets this bucket; the bucket stays until its data has been checked and the bucket is removed in a later change."

  validation {
    condition     = var.state_metadata_ttl_days >= 14 && var.state_metadata_ttl_days <= 365
    error_message = "state_metadata_ttl_days must be between 14 and 365."
  }
}

variable "key_broker_url" {
  type        = string
  default     = ""
  description = "Internal URL of the always-on CPU-TDX Key-Broker (TL_KEY_BROKER_URL, e.g. http://10.87.0.2:8443). The scheduler cannot park, reserve or release without it."
}

variable "broker_release_json" {
  type        = string
  default     = ""
  description = "The signed broker release (signed-broker-release.json), as its JSON content (TL_BROKER_RELEASE_JSON). Public. Every worker checks the broker against it and refuses a batch without it, so it is required once key_broker_url is set."
}

variable "broker_release_rekor_json" {
  type        = string
  default     = ""
  description = "The Rekor inclusion bundle of broker_release_json, as its JSON content (TL_BROKER_RELEASE_REKOR_JSON). Public."
}

# ---- Sharing and fleet --------------------------------------------------------------------------------------------------
# One sharing mode per deployment, matching the key broker: standard (up to four distinct people per model generation) or
# rolling (up to sixteen, with every participant's signed shared_tee_rolling_4x16_v1 opt-in). There are no solo jobs: a job
# with cobatch_mode "none" is refused (403 solo_mode_unavailable).

variable "rolling_sharing" {
  type        = bool
  default     = false
  description = "Rolling sharing (TL_ROLLING_SHARING=1): up to 16 distinct people per model generation, at most 4 at a time, each with a signed shared_tee_rolling_4x16_v1 opt-in. It must match the key broker's mode. False is standard sharing (shared_tee_v1)."

  validation {
    condition     = !var.rolling_sharing
    error_message = "rolling_sharing is not available yet: the key broker and worker entry points do not run the rolling mode."
  }
}

variable "slots_per_worker" {
  type        = number
  default     = 4
  description = "Concurrent extraction slots per warm-pool H100 CC VM (TL_SLOTS_PER_WORKER). The scheduler accepts 1 to 4; rolling sharing needs exactly 4."

  validation {
    condition     = var.slots_per_worker >= 1 && var.slots_per_worker <= 4
    error_message = "slots_per_worker must be between 1 and 4."
  }
}

variable "members_per_generation" {
  type        = number
  default     = 0
  description = "Distinct people one model generation admits (TL_MEMBERS_PER_GENERATION). 0 is the consent ceiling: 4 with standard sharing, 16 with rolling. A smaller number is a lower cap; a larger one never exceeds the ceiling."

  validation {
    condition     = var.members_per_generation >= 0 && var.members_per_generation <= 16
    error_message = "members_per_generation must be between 0 and 16."
  }
}

variable "max_workers" {
  type        = number
  default     = 1
  description = "Hard cap on warm-pool H100 CC VMs alive at once (TL_MAX_WORKERS)."

  validation {
    condition     = var.max_workers >= 1 && var.max_workers <= 32
    error_message = "max_workers must be between 1 and 32."
  }
}

variable "max_active_jobs_per_account" {
  type        = number
  default     = 1
  description = "Maximum concurrent active jobs per authenticated account (TL_MAX_ACTIVE_JOBS_PER_ACCOUNT)."
}

variable "max_jobs_per_account_per_day" {
  type        = number
  default     = 3
  description = "Maximum jobs per authenticated account per UTC day (TL_MAX_JOBS_PER_ACCOUNT_PER_DAY); a job is charged when its key is released."
}

variable "max_queued_jobs" {
  type        = number
  default     = 100
  description = "Maximum total active/queued jobs admitted before returning 429 queue_full (TL_MAX_QUEUED_JOBS)."
}

variable "max_queued_updates" {
  type        = number
  default     = 500
  description = "Maximum total active/waiting background updates admitted before returning 429 queue_full (TL_MAX_QUEUED_UPDATES)."

  validation {
    condition     = var.max_queued_updates >= 0
    error_message = "max_queued_updates must not be negative."
  }
}

variable "update_weekdays" {
  type        = string
  default     = ""
  description = "UTC days of the background update run, for example \"sun\" (weekly) or \"mon,tue,wed,thu,fri,sat,sun\" (nightly) (TL_UPDATE_WEEKDAYS). Empty turns background updates off."
  validation {
    condition     = var.update_weekdays == "" || can(regex("^(mon|tue|wed|thu|fri|sat|sun)(,(mon|tue|wed|thu|fri|sat|sun))*$", var.update_weekdays))
    error_message = "update_weekdays must be empty or a comma-separated list of mon, tue, wed, thu, fri, sat, sun."
  }
}

variable "update_hour_utc" {
  type        = number
  default     = 9
  description = "UTC hour at which the background update run starts (TL_UPDATE_HOUR_UTC). Updates are taken for the 20 hours before it."
  validation {
    condition     = var.update_hour_utc >= 0 && var.update_hour_utc <= 23 && floor(var.update_hour_utc) == var.update_hour_utc
    error_message = "update_hour_utc must be a whole number from 0 to 23."
  }
}

variable "worker_heartbeat_timeout_seconds" {
  type        = number
  default     = 600
  description = "Stale heartbeat deadline (seconds) before the scheduler treats a warm-pool VM as lost (TL_WORKER_HEARTBEAT_TIMEOUT_SECONDS)."
}

variable "worker_idle_timeout_seconds" {
  type        = number
  default     = 900
  description = "Idle timeout (seconds) with zero active jobs before draining a warm-pool H100 VM (TL_WORKER_IDLE_TIMEOUT_SECONDS)."

  validation {
    condition     = var.worker_idle_timeout_seconds >= 60 && var.worker_idle_timeout_seconds <= 7200
    error_message = "worker_idle_timeout_seconds must be between 60 and 7200."
  }
}

variable "worker_drain_headroom_seconds" {
  type        = number
  default     = 21600
  description = "A warm-pool H100 VM takes a new job only if it has more than this many seconds of life left before max_run_seconds (TL_WORKER_DRAIN_HEADROOM_SECONDS). It no longer limits a running job: a pool job runs until the VM's deadline minus the seal margin. Default 6 h."

  validation {
    condition     = var.worker_drain_headroom_seconds >= 600 && var.worker_drain_headroom_seconds <= var.max_run_seconds - 3600
    error_message = "worker_drain_headroom_seconds must be between 600 and max_run_seconds minus 3600."
  }
}

variable "worker_admission_window_seconds" {
  type        = number
  default     = 12600
  description = "A warm-pool H100 VM keeps accepting new people until this many seconds after the latest one was admitted (the first job counts; every admission moves it) (TL_WORKER_ADMISSION_WINDOW_SECONDS). A running build is never cut by it: running builds finish, then the VM shuts down after worker_idle_timeout_seconds idle, and max_run_seconds is still the hard ceiling. Default 3.5 h."

  validation {
    condition     = var.worker_admission_window_seconds >= 600 && var.worker_admission_window_seconds <= 86400
    error_message = "worker_admission_window_seconds must be between 600 and 86400."
  }
}

# ---- State: Firestore ---------------------------------------------------------------------------------------------------

variable "firestore_database_id" {
  type        = string
  default     = "tl-teegen-scheduler"
  description = "Id of the Firestore (Native mode) database the scheduler keeps its jobs, batches and workers in (TL_FIRESTORE_DATABASE). A dedicated named database, so nothing else in the project shares it; \"(default)\" is also accepted. A deleted database id cannot be reused for a few minutes."

  validation {
    condition     = can(regex("^(\\(default\\)|[a-z][a-z0-9-]{2,61}[a-z0-9])$", var.firestore_database_id))
    error_message = "firestore_database_id must be \"(default)\" or 4-63 lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "firestore_collection_prefix" {
  type        = string
  default     = "rs_"
  description = "Prefix of every collection the scheduler uses (TL_FIRESTORE_PREFIX), so two deployments can share a database."

  validation {
    condition     = can(regex("^[a-z0-9_]{0,32}$", var.firestore_collection_prefix))
    error_message = "firestore_collection_prefix must be up to 32 lowercase letters, digits and underscores."
  }
}

# ---- Tick -----------------------------------------------------------------------------------------------------------------

variable "enable_tick_cron" {
  type        = bool
  default     = true
  description = "Create the Cloud Scheduler job that POSTs /v1/teegen/tick. The tick re-drives anything left pending, expires jobs and reaps lost workers; launching after a park and deleting after a worker shutdown also happen inline, so the tick is the backstop, not the only path."
}

variable "tick_cron_schedule" {
  type        = string
  default     = "* * * * *"
  description = "5-field cron schedule of the tick job (UTC). Default: every minute."
}

# ---- Beta (non-production) switches -----------------------------------------------------------------------------------
# The beta TEE in the test project turns these on to run the stack with throwaway trust and tear it down completely. Every
# default is the value production runs today, so a plan against production shows no change.

variable "allow_static_client_tokens_dev" {
  type        = bool
  default     = false
  description = "BETA ONLY. When true, sets TL_ALLOW_STATIC_CLIENT_TOKENS_DEV=1 and TL_STATIC_CLIENT_TOKENS so the scheduler accepts the fixed bearer tokens in static_client_tokens as client credentials, each mapped to one account (needs a non-empty static_client_tokens). Production keeps this false: clients present hosted EdDSA JWTs."
}

variable "static_client_tokens" {
  type        = string
  default     = ""
  sensitive   = true
  description = "BETA ONLY. Comma-separated token=account pairs (TL_STATIC_CLIENT_TOKENS). Refused unless allow_static_client_tokens_dev is true. Every holder of one token is one account, so the per-account limits apply to them together."
}

variable "firestore_deletion_protection" {
  type        = bool
  default     = true
  description = "When true (production) the Firestore database has delete protection on and is only abandoned, never deleted, when the stack is destroyed. The beta sets false so its teardown deletes the database."
}

variable "cloud_run_deletion_protection" {
  type        = bool
  default     = true
  description = "Cloud Run deletion protection of the scheduler service (true is the provider default). The beta sets false so its teardown can delete the service."
}

variable "bucket_force_destroy" {
  type        = bool
  default     = false
  description = "BETA ONLY. When true the ciphertext buckets and the artifacts bucket this stack creates are deleted with their objects on destroy. Production keeps false."
}

variable "artifacts_bucket_name" {
  type        = string
  default     = ""
  description = "BETA ONLY. Name of an existing bucket that holds the worker's closed artifacts. The stack then only grants the worker read access and does not create, change or destroy that bucket. Empty (production): the stack creates <project_id>-tl-teegen-artifacts."

  validation {
    condition     = var.artifacts_bucket_name == "" || can(regex("^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$", var.artifacts_bucket_name))
    error_message = "artifacts_bucket_name must be empty or a valid GCS bucket name (3-63 lowercase letters, digits, dots, underscores and hyphens)."
  }
}

variable "artifacts_bucket_prefix" {
  type        = string
  default     = ""
  description = "BETA ONLY. Object prefix of the closed artifacts inside the bucket, without a leading or trailing slash. Empty (production): the artifacts are at the top of the bucket."

  validation {
    condition     = var.artifacts_bucket_prefix == "" || can(regex("^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$", var.artifacts_bucket_prefix))
    error_message = "artifacts_bucket_prefix must be empty or path segments of letters, digits, dots, underscores and hyphens joined by single slashes."
  }
}

variable "require_client_jwt" {
  type        = bool
  default     = true
  description = "When true (production), the scheduler needs client_jwks_url, client_jwt_issuer and client_jwt_audience. The beta sets false and authenticates clients with static tokens instead; false is refused unless allow_static_client_tokens_dev is true."
}
