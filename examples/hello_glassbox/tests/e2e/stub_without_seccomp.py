"""The kernel's test rig starts the box from `tests/e2e/` of the crate that includes it, which is this example. This hands over to the original."""
import pathlib
import runpy

ROOT = pathlib.Path(__file__).resolve().parents[4]
runpy.run_path(str(ROOT / "crates/tl-enclave-kernel/tests/e2e/stub_without_seccomp.py"), run_name="__main__")
