# Google Cloud Infrastructure (`tee/infra/gcp/`)

| Path | Contents |
|---|---|
| [`images/`](images/README.md) | Dockerfiles, hash-locked dependencies, `repro_build.py`, `release-manifest.json` and the release staging scripts |
| [`stacks/tee_gen/`](stacks/tee_gen/README.md) | Terraform for the H100 workers, scheduler, network, database and storage |
| [`stacks/key_broker/`](stacks/key_broker/README.md) | Terraform for the Key Broker VM, and the script that installs its worker policy |

The operator controls this infrastructure, so it is not what protects your messages. See [SECURITY.md](../../../SECURITY.md).

## Google's Documentation

- [Confidential Space token claims](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/reference/token-claims)
- [Confidential Space launch policies](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/reference/launch-policies)
- [Deploying Confidential Space workloads](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/deploy-workloads)
