"""Unit tests for stub/box_stub.py: strict USTAR archive checks, and what the stub hands to and takes from the closed code."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import box_stub  # noqa: E402


def _make_tar(entries: list[tuple[str, bytes, bytes | None, dict | None]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:", format=tarfile.USTAR_FORMAT) as tf:
        for name, data, linkname, pax in entries:
            info = tarfile.TarInfo(name=name)
            if linkname is not None:
                info.type = tarfile.SYMTYPE
                info.linkname = linkname.decode()
                tf.addfile(info)
            else:
                info.type = tarfile.REGTYPE
                info.size = len(data)
                if pax:
                    info.pax_headers = pax
                tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class BoxStubTests(unittest.TestCase):
    def test_valid_closed_code_ustar_extracts_cleanly(self) -> None:
        raw = _make_tar([
            ("closed_box/__init__.py", b"", None, None),
            ("closed_box/entry.py", b"def run_boxed_job(**kw):\n    return kw\n", None, None),
        ])
        with tempfile.TemporaryDirectory() as td:
            arc = Path(td) / "closed-code.tar"
            arc.write_bytes(raw)
            dest = Path(td) / "out"
            out = box_stub.verify_and_extract_ustar(
                str(arc), str(dest), hashlib.sha256(raw).hexdigest(), len(raw)
            )
            self.assertTrue((Path(out) / "closed_box" / "entry.py").is_file())

    def test_rejects_sha256_mismatch_symlink_traversal_stdlib_and_duplicates(self) -> None:
        good = _make_tar([("closed_box/entry.py", b"x=1\n", None, None)])
        with tempfile.TemporaryDirectory() as td:
            arc = Path(td) / "a.tar"
            arc.write_bytes(good)
            with self.assertRaisesRegex(box_stub.StubError, "sha256 mismatch"):
                box_stub.verify_and_extract_ustar(str(arc), str(Path(td) / "o1"), "0" * 64, len(good))

            cases = [
                ("symlink", [("closed_box/evil.py", b"", b"/etc/passwd", None)]),
                ("traversal", [("../escape.py", b"x=1", None, None)]),
                ("stdlib_shadow", [("json/evil.py", b"x=1", None, None)]),
                ("published_shadow", [("gen_perimeter/evil.py", b"x=1", None, None)]),
                ("non_py", [("closed_box/evil.so", b"ELF", None, None)]),
                ("duplicate", [("closed_box/a.py", b"1", None, None), ("closed_box/a.py", b"2", None, None)]),
            ]
            for label, entries in cases:
                raw = _make_tar(entries)
                arc.write_bytes(raw)
                with self.subTest(label=label):
                    with self.assertRaises(box_stub.StubError):
                        box_stub.verify_and_extract_ustar(
                            str(arc), str(Path(td) / f"out-{label}"), hashlib.sha256(raw).hexdigest(), len(raw)
                        )

    def test_rejects_pax_headers(self) -> None:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:", format=tarfile.PAX_FORMAT) as tf:
            info = tarfile.TarInfo(name="closed_box/a.py")
            data = b"x=1\n"
            info.size = len(data)
            info.pax_headers = {"comment": "evil"}
            tf.addfile(info, io.BytesIO(data))
        raw = buf.getvalue()
        with tempfile.TemporaryDirectory() as td:
            arc = Path(td) / "pax.tar"
            arc.write_bytes(raw)
            with self.assertRaises(box_stub.StubError):
                box_stub.verify_and_extract_ustar(
                    str(arc), str(Path(td) / "out"), hashlib.sha256(raw).hexdigest(), len(raw)
                )

    def test_rejects_gnu_long_name_records(self) -> None:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:", format=tarfile.GNU_FORMAT) as tf:
            info = tarfile.TarInfo(name="closed_box/" + "a" * 120 + ".py")
            info.size = 4
            tf.addfile(info, io.BytesIO(b"x=1\n"))
        raw = buf.getvalue()
        self.assertIn(b"././@LongLink", raw)
        with tempfile.TemporaryDirectory() as td:
            arc = Path(td) / "gnu.tar"
            arc.write_bytes(raw)
            with self.assertRaisesRegex(box_stub.StubError, "member type or header"):
                box_stub.verify_and_extract_ustar(
                    str(arc), str(Path(td) / "out"), hashlib.sha256(raw).hexdigest(), len(raw)
                )

    def test_refuses_to_start_without_isolated_mode(self) -> None:
        for flags, want in (([], "isolated mode"), (["-I"], "usage: box_stub.py")):
            run = subprocess.run([sys.executable, *flags, str(HERE / "box_stub.py")], capture_output=True, text=True, timeout=30)
            self.assertNotEqual(run.returncode, 0)
            self.assertIn(want, run.stderr)

    def test_refuses_an_image_that_already_has_a_closed_box(self) -> None:
        """S15: one in the image's own import paths was found only when it was imported."""
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "closed_box").mkdir()
            (Path(td) / "closed_box/__init__.py").write_text("raise SystemExit('imported')\n")
            for paths, want in (([td], "closed_box already resolvable"), ([], "invalid seccomp bpf bytecode")):
                r_fd, w_fd = os.pipe()
                os.write(w_fd, json.dumps({"import_paths": paths}).encode() + b"\n")   # no filter, so nothing after the check runs
                os.close(w_fd)
                command = [sys.executable, "-I", str(HERE / "box_stub.py"), str(r_fd)]
                run = subprocess.run(command, pass_fds=(r_fd,), capture_output=True, text=True, timeout=30)
                os.close(r_fd)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn(want, run.stderr)

    def test_the_closed_code_gets_its_arguments_and_only_its_results_leave(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            job = Path(td) / "batch" / "slot0"
            for name in ("in", "out", "work/made"):
                (job / name).mkdir(parents=True)
            (job / "in/job.json").write_text(json.dumps({"tenant_id": "ab", "seq": 1, "prev_manifest_hash": None}))
            (job / "work/stage_telemetry.json").write_text("{}")
            got: dict = {}

            def run_boxed_job(**kwargs: object) -> Path:
                got.update(kwargs)
                for name in ("graph.db", "answers.bin", "private.txt"):
                    (job / "work/made" / name).write_text(name)
                return job / "work/made"

            cfg = {"job_dir": str(job), "model_fd": 3, "per_job_workers": 96, "runtime_manifest": "/a/m.json"}
            box_stub.run_closed_job(types.SimpleNamespace(run_boxed_job=run_boxed_job), cfg)
            self.assertEqual(sorted(p.name for p in (job / "out").iterdir()), ["answers.bin", "box_telemetry.json", "graph.db"])
        self.assertEqual(got["batch_root"], job.parent)
        self.assertEqual(got["item"], {"job_id": "slot0", "tenant_id": "ab", "seq": 1, "prev_manifest_hash": None})
        self.assertEqual((got["model_link_fd"], got["per_job_workers"], got["adapters"]), (3, 96, frozenset()))
        self.assertEqual(got["weights_dir"], Path("/nonexistent/weights"))

    def test_pipe_config_parser(self) -> None:
        r_fd, w_fd = os.pipe()
        bpf = struct.pack("=HBBI", 0x06, 0, 0, 0x7FFF0000)
        os.write(w_fd, b'{"archive_size":1}\n' + bpf)
        os.close(w_fd)
        cfg, got_bpf = box_stub.read_pipe_config(r_fd)
        self.assertEqual(cfg, {"archive_size": 1})
        self.assertEqual(got_bpf, bpf)


if __name__ == "__main__":
    unittest.main()
