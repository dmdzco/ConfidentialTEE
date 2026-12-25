# Shared Attestation Verifier (`tee/shared/`)

`threadline_tee/gcp.py` is a small verifier for the claims of a Google Confidential Space attestation token. It checks Google's signature, the platform and image claims, and the nonces that bind a key to the machine. It refuses anything that is not such a token.

The tools and tests in [`tee/verify/`](../verify/README.md) import it. It is not the verifier that decides whether a worker gets your keys: the Mac library (`macapp/Sources/ThreadlineTEECore/`) and the Key Broker (`tee/key_broker/verifier.py`) have their own.
