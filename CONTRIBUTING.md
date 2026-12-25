# Contributing

Thank you for looking closely at this code. Finding a hole in it is the most useful thing you can do.

## This Repository Is Generated

Backstory develops this code in a private repository. Each snapshot here is exported from one commit of it by a deterministic tool that copies an allowlist of files and writes the public documents. `PUBLIC_EXPORT_MANIFEST.json` records that commit and the SHA-256 of every exported file.

A change made directly here would be overwritten by the next snapshot, so **we do not merge pull requests on GitHub**.

## Report a Vulnerability Privately

Do not open a public issue or pull request for a jail escape, an attestation bypass, a digest mismatch or a protocol bug. Use GitHub Security Advisories on this repository, or email `security@byblio.ai`. [SECURITY.md](SECURITY.md#6-reporting-a-vulnerability) has the details.

## Issues and Pull Requests

- **Issues** are welcome for other bugs, unclear or wrong documentation, and build or test failures. Say which commit you used, what you ran and what you saw.
- **Pull requests** are welcome as a way to propose a change. A maintainer reviews it here. If we accept it, we apply it in the private repository, it appears in a later snapshot, and we close the pull request.
- Contributions are under the [Apache License, Version 2.0](LICENSE), as its section 5 describes.

The extraction code and the fine-tuned weights are closed, so changes to them cannot be proposed here.

## Run the Tests Before You Propose a Change

Follow [Running the Tests](README.md#running-the-tests) in the README. It covers the Python tests, the Swift tests and the jail escape attempts. Please add a test for any behaviour you change, and include what you ran in the pull request.
