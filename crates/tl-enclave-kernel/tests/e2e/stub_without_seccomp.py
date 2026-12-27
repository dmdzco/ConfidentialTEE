"""Runs the real box_stub.py. Only the installation of the Linux system-call filter is left out."""
import importlib.util
import pathlib

path = pathlib.Path(__file__).resolve().parents[4] / "stub" / "box_stub.py"
spec = importlib.util.spec_from_file_location("box_stub", path)
stub = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stub)


def check_filter_only(bpf: bytes) -> None:
    assert len(bpf) == 323 * 8, "the kernel must send the compiled filter"


stub.install_seccomp_bpf = check_filter_only
raise SystemExit(stub.main())
