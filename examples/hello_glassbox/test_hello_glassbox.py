"""Tests of the reference example: the job works, every attack is refused, and nothing here gets into an attested image.

    python3 -m unittest examples/hello_glassbox/test_hello_glassbox.py -v
"""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE), str(ROOT / "stub")]
import docker_context  # noqa: E402
import pack_workload  # noqa: E402
import run_hello  # noqa: E402

STANDALONE = (ROOT / "crates").is_dir()
ATTACKS = {
    "altered root keys", "altered worker policy", "a policy without its own Rekor entry", "a policy older than the client accepts",
    "an altered attestation token", "a genuine token with another VM's key", "weights that nobody approved",
    "a second job for a VM that already had one",
    "an altered receipt", "a result with an altered attestation token", "an altered result manifest", "altered result keys", "a result of an image revoked since",
    "an altered chunk", "a shortened chunk", "a missing last chunk", "another file's chunk",
    "another workload than the pinned one",
}


@unittest.skipUnless(STANDALONE, "runs in the exported repository only")
class HelloGlassBox(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.program = run_hello.build()
        cls.outcome = run_hello.run(cls.program, "one two three")

    def test_a_job_goes_through_the_whole_stack(self) -> None:
        answer = json.loads(self.outcome.results["graph.db"])
        self.assertEqual(answer, {"echo": {"hello": "one two three"}, "words": {"hello": 3},
                                  "model_said": "Hello from the model! You asked: Say hello. I counted 3 words."})
        self.assertEqual(
            set(self.outcome.results),
            {"graph.db", "graph-state.json", "answers.bin", "box_telemetry.json", "kernel_telemetry.json"},
        )

    def test_every_attack_is_refused(self) -> None:
        self.assertEqual(set(self.outcome.refused), ATTACKS)

    def test_a_workload_that_fails_gives_no_result(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "entry.py").write_text("def run_boxed_job(**_):\n    raise SystemExit(3)\n")
            with self.assertRaisesRegex(RuntimeError, "job_failed"):
                run_hello.run(self.program, "text", Path(folder))

    def test_the_stub_refuses_another_archive(self) -> None:
        """The same check again inside the jail, by the real `box_stub.py`, on the bytes that it then runs."""
        import box_stub

        good = pack_workload.pack(HERE / "hello_workload")
        pin = (hashlib.sha256(good).hexdigest(), len(good))
        with tempfile.TemporaryDirectory() as folder:
            archive = Path(folder) / "closed-code.tar"
            archive.write_bytes(good)
            box_stub.verify_and_extract_ustar(str(archive), f"{folder}/good", *pin)
            self.assertTrue((Path(folder) / "good/closed_box/entry.py").is_file())
            for number, bad in enumerate((good.replace(b"word", b"w0rd", 1), good[:-512], good + bytes(512))):
                archive.write_bytes(bad)
                with self.assertRaises(box_stub.StubError):
                    box_stub.verify_and_extract_ustar(str(archive), f"{folder}/bad-{number}", *pin)
                self.assertFalse((Path(folder) / f"bad-{number}").exists())

    def test_nothing_under_examples_enters_an_attested_image(self) -> None:
        files = docker_context.read_folder(ROOT)
        self.assertTrue(any(path.startswith("examples/") for path in files))
        report = docker_context.report(files)
        self.assertEqual(report["examples_files"], 0)
        for name in docker_context.DOCKERFILES:
            self.assertEqual(report["dockerfiles"][name]["examples_bytes"], 0)
            self.assertFalse([path for path in report["dockerfiles"][name]["sources"] if path.startswith("examples/")])

    def test_the_example_adds_no_crate(self) -> None:
        def crates(lock: Path) -> set[tuple[str, ...]]:
            packages = lock.read_text().split("[[package]]")[1:]
            return {tuple(line for line in package.splitlines() if line.startswith(("name", "version", "checksum"))) for package in packages}

        extra = crates(HERE / "Cargo.lock") - crates(ROOT / "Cargo.lock")
        self.assertEqual([crate[0] for crate in extra], ['name = "hello-glassbox"'])
        self.assertNotIn("examples", (ROOT / "Cargo.toml").read_text())


class Packing(unittest.TestCase):
    def test_the_same_files_give_the_same_archive(self) -> None:
        folder = HERE / "hello_workload"
        self.assertEqual(pack_workload.pack(folder), pack_workload.pack(folder))

    def test_the_pins_are_what_the_kernel_computes(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "base").mkdir()
            (Path(folder) / "base/model.safetensors").write_bytes(b"weights")
            pins = pack_workload.pins(b"archive", Path(folder))
        digest = hashlib.sha256(b"weights").hexdigest()
        self.assertEqual(pins["closed_code"], {"sha256": hashlib.sha256(b"archive").hexdigest(), "size": 7})
        self.assertEqual(pins["weights_hash"], "sha256:" + hashlib.sha256(f"base/model.safetensors\0{digest}\n".encode()).hexdigest())


class DockerContext(unittest.TestCase):
    FILES = {".dockerignore": b"**\n!Cargo.toml\n!crates/*/src/**\n", "Cargo.toml": b"x", "crates/a/src/deep/lib.rs": b"abc", "crates/a/tests/t.rs": b"t",
             "examples/e.py": b"e", "Dockerfile.broker": b"FROM scratch\nCOPY Cargo.toml ./\nCOPY crates/ crates/\n", "Dockerfile.kernel": b"FROM scratch\nCOPY . .\n"}

    def report(self, **changed: bytes) -> dict:
        names = {"ignore": ".dockerignore", "broker": "Dockerfile.broker", "kernel": "Dockerfile.kernel", "extra": "Dockerfile.kernel.dockerignore"}
        good = {**self.FILES, "Dockerfile.kernel": b"FROM scratch\nCOPY --chmod=0444 \\\n  # why\n  Cargo.toml /x\n"}
        return docker_context.report({**good, **{names[key]: value for key, value in changed.items()}})

    def test_it_follows_the_ignore_file_and_every_copy(self) -> None:
        images = self.report()["dockerfiles"]
        self.assertEqual(images["Dockerfile.broker"]["sources"], ["Cargo.toml", "crates/a/src/deep/lib.rs"])
        self.assertEqual((images["Dockerfile.broker"]["bytes"], images["Dockerfile.kernel"]["sources"]), (4, ["Cargo.toml"]))

    def test_whatever_could_let_examples_in_is_refused(self) -> None:
        opened = self.FILES[".dockerignore"] + b"!examples/**\n"
        for change in ({"ignore": opened}, {"ignore": b""}, {"ignore": b"**\n!**/*.py\n"}, {"extra": b""}, {"kernel": b"COPY . .\n"}, {"kernel": b"ADD Cargo.toml /\n"},
                       {"kernel": b"COPY examples/ /x\n"}, {"kernel": b"RUN --mount=type=bind,target=/x true\n"}, {"kernel": b"COPY $WHAT /x\n"}, {"kernel": b"COPY crates/../examples /x\n"}):
            with self.subTest(change), self.assertRaises(docker_context.ContextError):
                self.report(**change)


if __name__ == "__main__":
    unittest.main()
