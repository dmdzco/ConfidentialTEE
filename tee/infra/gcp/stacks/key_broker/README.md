# Key Broker Terraform Stack (`tee/infra/gcp/stacks/key_broker/`)

One always-on Intel TDX Confidential Space VM (`c3-standard-4`) that runs the Key Broker.

- **VM (`broker_vm.tf`):** TDX, Secure Boot, vTPM and a Confidential Space 261100 image. Log redirection, memory monitoring and the serial port are off. The container image must be given by digest.
- **Network (`network.tf`):** a fixed internal address and no external one. Incoming traffic is allowed only from the scheduler's subnet (`10.88.0.0/24` by default) on TCP 8443. Outgoing traffic is allowed only to Google's private API addresses (`199.36.153.8/30`) on TCP 80 and 443.

The operator controls these settings. The Mac relies on the broker's attestation, not on this Terraform.

## Installing the Worker Policy (`bootstrap_policy.py`)

After each start, the broker needs a signed worker policy. The script checks the root signatures, dates and Rekor proof, sends the policy to the broker, and confirms that the broker made it active. It refuses to replace a policy while grants are waiting, unless you pass `--force`. If it cannot read the broker's status, it skips that check and continues.

## Usage and Tests

This stack does not have a committed provider lock file, so `terraform init` creates one:

```bash
cd tee/infra/gcp/stacks/key_broker
terraform fmt -check -diff
terraform init -backend-config="bucket=<terraform-state-bucket>"
```

From the repository root, without cloud access:

```bash
PYTHONPATH="$PWD:$PWD/tee:$PWD/tee/shared:$PWD/tee_platform/src" \
  python3 -m pytest tee/infra/gcp/stacks/key_broker/tests -q
```
