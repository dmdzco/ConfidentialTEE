# Scheduler (`tee/scheduler/`)

A FastAPI service on Cloud Run (`uvicorn tee.scheduler.app:app`). It queues encrypted jobs, starts and deletes H100 VMs, relays messages to the Key Broker and returns sealed results.

**The scheduler is not trusted.** It has no decryption keys. It does see:

- which account submitted a job, and when;
- the number and size of uploads;
- job timing, success or failure code, and which jobs share a machine;
- the signed result manifest, with the exact size and SHA-256 of each result file.

It can also delay, drop or refuse jobs.

## Sharing

- **Standard (`shared_tee_v1`):** up to four jobs at a time, and at most four different people per model-server generation.
- **Rolling (`shared_tee_rolling_4x16_v1`):** up to 16 people per generation, four at a time. The scheduler has code for this, but the shipped broker and worker do not run it, and the Terraform refuses to turn it on.
- Jobs that ask not to share a machine are refused with `403 solo_mode_unavailable`.

## Modules

| Module | Role |
|---|---|
| `config.py` | Settings from environment variables |
| `store.py` | Job records: Firestore in production, memory in tests |
| `blobs.py` | Ciphertext objects, which can be created but not overwritten |
| `auth.py` | Checks client, worker and cron tokens |
| `broker.py` | Client for the Key Broker |
| `launcher.py` | Creates and deletes VMs |
| `planner.py` | Decides which waiting jobs a worker takes |
| `reconcile.py` | Starts and stops VMs and cleans up expired jobs |
| `updates.py` | Scheduled updates of existing graphs. Off unless configured. |
| `app.py`, `client_api.py`, `worker_api.py`, `core.py` | HTTP routes, limits and shared logic |

## Tests

From the repository root:

```bash
PYTHONPATH="$PWD:$PWD/tee:$PWD/tee/shared:$PWD/tee_platform/src" \
  python3 -m pytest tee/scheduler/tests -q
```
