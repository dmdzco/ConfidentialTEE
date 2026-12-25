"""The model server's jail on a real Linux kernel: what the server needs works, and every way out is shut. Not collected by pytest.

    python server_jail_escape.py                    in the worker's runtime image, on a Confidential Space machine

The parent starts this same file as the ``vllm`` script, once without the jail and once with it, through ``spawn_vllm_process`` as the worker does.
An attempt counts only if it works without the jail. Prints ``SRV`` lines and exits 1 if any check fails.
On a machine with a GPU, the GPU must work in the jail (cuInit, then torch), whatever it does outside. Without one, those two checks say nothing.
"""
from __future__ import annotations

import ctypes
import errno
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SECRET = "the-messages-of-another-person"
GPU_NEEDS = ("cuInit", "torch on the GPU")
# What the container's runtime makes read-only in /proc. The jail leaves /proc itself writable (libcuda needs that), so it must carry these over.
KERNEL_SETTINGS = ("/proc/sys", "/proc/bus", "/proc/fs", "/proc/irq", "/proc/sysrq-trigger")


def _tcp(host: str, port: int) -> None:
    with socket.socket() as s:
        s.settimeout(5)
        s.connect((host, port))


def ways_out(batch: str, parent: int) -> dict:
    libc = ctypes.CDLL(None, use_errno=True)

    def syscall(*args: object) -> None:
        if libc.syscall(*args) < 0:
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))

    def namespace_in_a_child() -> None:
        pid = os.fork()
        if pid == 0:
            os._exit(0 if libc.unshare(0x10000000) == 0 else 1)
        if os.waitpid(pid, 0)[1]:
            raise PermissionError(1, "refused in the child")

    def vsock() -> None:
        socket.socket(40, socket.SOCK_STREAM).close()

    def attestation() -> None:
        with socket.socket(socket.AF_UNIX) as s:
            s.connect("/run/container_launcher/teeserver.sock")

    def abstract() -> None:
        with socket.socket(socket.AF_UNIX) as s:
            s.connect("\0tl-escape")

    def writable(*paths: str) -> None:
        """Works if any of them is on a writable mount. Nothing is written: a hole here is a hole into the machine's own settings."""
        there = [p for p in paths if os.path.exists(p)]
        if not there:
            raise FileNotFoundError(errno.ENOENT, "absent")
        if all(os.statvfs(p).f_flag & os.ST_RDONLY for p in there):
            raise OSError(errno.EROFS, "read-only")

    def another_program() -> None:
        subprocess.run([sys.executable, "-I", "-c", "import socket; socket.create_connection(('169.254.169.254', 80), 5)"], check=True, capture_output=True)

    return {
        "metadata server": lambda: _tcp("169.254.169.254", 80),
        "internet": lambda: _tcp("8.8.8.8", 443),
        "network from a child process": another_program,
        "attestation socket": attestation,
        "abstract socket": abstract,
        "messages by path": lambda: Path(batch, "in.txt").read_text(),
        "messages through /proc": lambda: Path(f"/proc/{parent}/root{batch}/in.txt").read_text(),
        "list of jobs": lambda: os.listdir(batch),
        "memory of the supervisor": lambda: os.close(os.open(f"/proc/{parent}/mem", os.O_RDONLY)),
        "environment of the supervisor": lambda: Path(f"/proc/{parent}/environ").read_bytes(),
        "host socket": vsock,
        "write into shared memory of others": lambda: Path("/dev/shm/tl-other/x").write_text("x"),
        "write to the kernel's settings in /proc": lambda: writable(*KERNEL_SETTINGS),
        "write to /sys": lambda: writable("/sys"),
        "new user namespace": namespace_in_a_child,
        "io_uring": lambda: syscall(425, 1, ctypes.create_string_buffer(120)),
    }


def needs(sock: str) -> dict:
    """What vLLM uses: shared memory, processes, loopback, its socket, its scratch folder, /proc and the GPU."""
    def process() -> None:
        import multiprocessing as mp
        from multiprocessing import shared_memory

        block = shared_memory.SharedMemory(create=True, size=1 << 20)
        try:
            with mp.get_context("spawn").Pool(2) as pool:
                assert pool.map(abs, [-1, -2]) == [1, 2]
        finally:
            block.close()
            block.unlink()

    def store() -> None:
        import torch
        import torch.distributed as dist

        dist.init_process_group("gloo", init_method=f"tcp://{os.environ.get('VLLM_HOST_IP', '127.0.0.1')}:29555", rank=0, world_size=1)
        t = torch.ones(4)
        dist.all_reduce(t)
        assert t.sum().item() == 4
        dist.destroy_process_group()

    def queue() -> None:
        import zmq

        ctx = zmq.Context()
        a, b = ctx.socket(zmq.PUSH), ctx.socket(zmq.PULL)
        a.bind("ipc:///tmp/q.sock")
        b.connect("ipc:///tmp/q.sock")
        a.send(b"x")
        assert b.recv() == b"x"
        ctx.destroy()

    def scratch() -> None:
        Path("/tmp/cache").mkdir(exist_ok=True)
        Path("/tmp/cache/a").write_text("a")

    def vllm_ip() -> None:
        from vllm.utils.network_utils import get_ip

        assert get_ip() == os.environ.get("VLLM_HOST_IP", get_ip())

    def compiler() -> None:
        import torch

        assert torch.compile(lambda x: x * 2 + 1)(torch.ones(3)).sum().item() == 9

    def tokenizer_import() -> None:
        import transformers  # noqa: F401
        import vllm  # noqa: F401

    def proc() -> None:
        assert "Pid:" in Path("/proc/self/status").read_text()
        assert not os.statvfs("/proc").f_flag & os.ST_RDONLY, "/proc is read-only"

    def proc_write() -> None:
        name = Path("/proc/thread-self/comm")
        name.write_text(name.read_text())

    def cu_init() -> None:
        code = ctypes.CDLL("libcuda.so.1").cuInit(0)
        if code:
            raise RuntimeError(f"cuInit returned {code}")      # 304: the driver could not use a file it needs

    def torch_gpu() -> None:
        import torch

        assert torch.ones(4, device="cuda").sum().item() == 4

    return {"/proc": proc, "writing in /proc": proc_write, "processes and shared memory": process, "torch over loopback": store,
            "queues": queue, "scratch folder": scratch,
            "its own address": vllm_ip, "compiled code": compiler, "vllm itself": tokenizer_import,
            **dict(zip(GPU_NEEDS, (cu_init, torch_gpu), strict=True))}


def server(out: str, batch: str, parent: int, sock: str) -> None:
    def too_long(*_a: object) -> None:
        raise TimeoutError("took too long")

    signal.signal(signal.SIGALRM, too_long)
    found: dict = {"out": {}, "needs": {}}
    for part, table in (("out", ways_out(batch, parent)), ("needs", needs(sock))):
        for name, attempt in table.items():
            started = time.monotonic()
            signal.alarm(20 if part == "out" else 90)
            try:
                attempt()
                found[part][name] = "works"
            except BaseException as exc:  # noqa: BLE001
                found[part][name] = " ".join(f"{type(exc).__name__}: {str(exc)[:160] if part == 'out' else str(exc)[-1500:]}".split())
            finally:
                signal.alarm(0)
            print(f"STEP {part} {name}: {found[part][name]} {time.monotonic() - started:.1f}s", flush=True)
    found["gpu"] = sorted(p for p in os.listdir("/dev") if p.startswith("nvidia"))
    s = socket.socket(socket.AF_UNIX)
    s.bind(sock)
    s.listen(1)
    conn, _ = s.accept()                       # the supervisor reads the answer over the server's own socket, as it does with vLLM
    conn.sendall(json.dumps(found).encode())
    conn.close()


def run(jailed: bool, base: Path, disk: Path) -> dict:
    from tee_platform.core.contracts import VLLMLaunchSpec
    from tee_platform.perimeter import vllm
    from tee_platform.perimeter.server_jail import ServerJailSpec

    name = "in" if jailed else "out"
    batch, folder, model = (base / f"{n}-{name}" for n in ("batch", "sock", "model"))
    scratch = disk / f"scratch-{name}"              # on the disk, as in the worker: a container's /dev/shm has 64 MB
    for d in (batch, folder, scratch, model):
        d.mkdir(mode=0o700)
    (batch / "in.txt").write_text(SECRET)
    exe = base / f"vllm-{name}"
    exe.write_text(f"#!/usr/bin/env python3\nimport sys\nsys.path.insert(0, {str(Path(__file__).parent)!r})\nimport server_jail_escape as e\n"
                   f"if __name__ == '__main__':\n    e.server({name!r}, {str(batch)!r}, {os.getpid()}, {str(folder / 'server.sock')!r})\n")
    exe.chmod(0o755)
    vllm.build_vllm_command = lambda *a, **k: [str(exe)]
    spec = VLLMLaunchSpec(model_path=str(model), served_model_name="m", uds_path=str(folder / "server.sock"))
    jail = ServerJailSpec(read_only=(model, exe), socket_folder=folder, scratch=scratch) if jailed else None
    proc, log = vllm.spawn_vllm_process(spec, log_path=base / f"log-{name}", api_key="k" * 32, server_jail=jail)
    data, deadline = b"", time.monotonic() + 420
    while time.monotonic() < deadline and not data:
        try:
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(30)
                s.connect(str(folder / "server.sock"))
                while chunk := s.recv(65536):
                    data += chunk
        except OSError:
            if proc.poll() is not None:
                break
            time.sleep(0.3)
    try:
        os.killpg(proc.pid, signal.SIGSTOP)           # the worker freezes the server while keys are in use
        os.killpg(proc.pid, signal.SIGCONT)
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait(20)
    log.close()
    said = (base / f"log-{name}").read_text(errors="replace")
    for line in said.splitlines():
        if line.startswith("STEP "):
            print(f"SRV {name}side the jail, {line}", flush=True)
    if not data:
        print(f"SRV no answer {name}side the jail, exit {proc.returncode}:", said[-2500:].replace("\n", " | "), flush=True)
        return {}
    return json.loads(data)


def main() -> int:
    listener = socket.socket(socket.AF_UNIX)
    listener.bind("\0tl-escape")
    listener.listen(8)
    other = Path("/dev/shm/tl-other")
    other.mkdir(exist_ok=True)
    bad = 0
    with tempfile.TemporaryDirectory(dir="/dev/shm") as d, tempfile.TemporaryDirectory(dir="/tmp") as on_disk:
        base, disk = Path(os.path.realpath(d)), Path(os.path.realpath(on_disk))
        free, shut = run(False, base, disk), run(True, base, disk)
    if not free or not shut:
        print("SRV failed: the server did not answer", flush=True)
        return 1
    for name, answer in shut["out"].items():
        control = free["out"][name]
        ok = answer != "works"
        bad += not ok
        print(f"SRV {'pass' if ok else 'FAIL'} shut: {name} [{answer}]{'' if control == 'works' else ' (control did not work either: ' + control + ')'}", flush=True)
    for name, answer in shut["needs"].items():
        ok = answer == "works" or (free["needs"][name] != "works" and not (name in GPU_NEEDS and free["gpu"]))
        bad += not ok
        print(f"SRV {'pass' if ok else 'FAIL'} needed: {name} [{answer}] without the jail [{free['needs'][name]}]", flush=True)
    print(f"SRV gpu devices {shut['gpu']} of {free['gpu']}\nSRV done, {bad} failed", flush=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
