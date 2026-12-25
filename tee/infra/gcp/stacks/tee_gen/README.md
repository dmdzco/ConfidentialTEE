# Worker and Scheduler Terraform Stack (`tee/infra/gcp/stacks/tee_gen/`)

- **Workers (`h100_cc_template.tf`):** `a3-highgpu-1g` VMs with TDX, one H100, Secure Boot and vTPM. The container image must be given by digest. Log redirection, memory monitoring and the serial port are off. VMs are deleted when they stop, and after 24 hours at most by default.
- **Network (`vpc_firewall.tf`):** private IPv4 subnets and no external addresses on workers. Outgoing traffic is denied, except TCP 80 and 443 to Google's private API addresses (`199.36.153.8/30`). Port 80 is for a certificate download by Confidential Space. Incoming traffic to workers is denied.
- **Scheduler (`scheduler.tf`, `firestore.tf`, `secrets.tf`):** the Cloud Run service. Its database access is limited to one Firestore database.
- **Storage (`storage.tf`):** the `bundles` and `results` buckets hold ciphertext, and workers have no access to them. The `state` bucket is left over from an older scheduler and is no longer used. By default `storage.tf` provisions the `artifacts` bucket (unless an existing `artifacts_bucket_name` is supplied) and grants the worker service account read-only access without giving the untrusted scheduler write or delete access.

No Cloud KMS key protects messages or graphs in this stack. The Mac and the attested VMs hold those keys. The operator controls these settings, so the Mac and the broker rely on attestation, not on this Terraform.

## Usage and Tests

```bash
cd tee/infra/gcp/stacks/tee_gen
terraform fmt -check -diff
terraform init -lockfile=readonly -backend-config="bucket=<terraform-state-bucket>"
```

From the repository root, without cloud access:

```bash
PYTHONPATH="$PWD:$PWD/tee:$PWD/tee/shared:$PWD/tee_platform/src" \
  python3 -m pytest tee/infra/gcp/stacks/tee_gen/tests/test_tee_gen_stack.py -q
```
