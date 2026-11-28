"""Host-only contract tests for the privileged USB maintenance queue.

These tests deliberately use a fake session and fake maintenance executor: a test
run must never open a serial device or invoke esptool.
"""
import importlib.util
import json
import tempfile
import unittest
import uuid
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "scripts" / "usb-queue.py"
spec = importlib.util.spec_from_file_location("usb_queue_maintenance_under_test", SCRIPT)
queue = importlib.util.module_from_spec(spec)
spec.loader.exec_module(queue)
MAINT_SCRIPT = Path(__file__).parents[1] / "scripts" / "usb-maintenance.py"
maint_spec = importlib.util.spec_from_file_location("usb_maintenance_under_test", MAINT_SCRIPT)
maint = importlib.util.module_from_spec(maint_spec)
maint_spec.loader.exec_module(maint)


class FakeMaintenance:
    def __init__(self, result=True, error=None):
        self.result, self.error, self.calls = result, error, []

    def execute(self, op, approved_sha256=None, emit=None):
        self.calls.append((op, approved_sha256))
        if self.error:
            raise self.error
        return self.result


class FakeConnect:
    def __init__(self):
        self.calls = []

    def __call__(self):
        self.calls.append(True)
        raise AssertionError("maintenance requests must not use the CRCTL transport")


def put(root, payload):
    ident = payload.setdefault("id", uuid.uuid4().hex)
    (root / "inbox" / (ident + ".json")).write_text(json.dumps(payload))
    return ident


def result(root, ident):
    return json.loads((root / "results" / (ident + ".json")).read_text())


class MaintenanceQueueTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        queue.setup(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_disabled_by_default_and_probe_reset_envelopes_are_exact(self):
        ident = put(self.root, {"op": "probe"})
        connect = FakeConnect()
        self.assertTrue(queue.process_one(self.root, connect))
        self.assertFalse(result(self.root, ident)["ok"])
        self.assertFalse(connect.calls)

        for op in ("probe", "reset"):
            maintenance = FakeMaintenance()
            ident = put(self.root, {"op": op})
            self.assertTrue(queue.process_one(self.root, connect, maintenance))
            self.assertEqual(maintenance.calls, [(op, None)])

    def test_flash_requires_lowercase_sha256_and_fresh_approval(self):
        digest = "a" * 64
        maintenance = FakeMaintenance()
        ident = put(self.root, {"op": "flash-app", "sha256": digest})
        original = queue._approve_flash
        queue._approve_flash = lambda request_id, sha, emit: True
        self.addCleanup(lambda: setattr(queue, "_approve_flash", original))
        self.assertTrue(queue.process_one(self.root, FakeConnect(), maintenance))
        self.assertEqual(maintenance.calls, [("flash-app", digest)])

        for bad in ("A" * 64, "a" * 63, "a" * 65, "not-a-digest"):
            maintenance = FakeMaintenance()
            ident = put(self.root, {"op": "flash-app", "sha256": bad})
            self.assertTrue(queue.process_one(self.root, FakeConnect(), maintenance))
            self.assertFalse(result(self.root, ident)["ok"])
            self.assertFalse(maintenance.calls)

    def _fake_driver(self, app_bytes):
        project = Path(self.tmp.name) / "project"
        release = project / ".usb-release"
        release.mkdir(parents=True)
        (project / ".pio-venv/bin").mkdir(parents=True)
        (project / ".pio-venv/bin/python").touch()
        (project / ".pio-core/packages/tool-esptoolpy").mkdir(parents=True)
        (project / ".pio-core/packages/tool-esptoolpy/esptool.py").touch()
        (release / "firmware.bin").write_bytes(app_bytes)
        (release / "partitions.bin").write_bytes(b"parts")
        (release / "boot_app0.bin").write_bytes(b"boot")
        obj = maint.Maintenance(project, "d8:85:ac:a4:39:a0", lambda: "/dev/cu.usbmodem-test",
                                lambda: None, lambda emit: True)
        obj._identify_rom = lambda *args, **kwargs: None
        obj._verify_reference = lambda *args, **kwargs: None
        obj._image_info_local = lambda *args, **kwargs: None
        obj._hard_reset = lambda *args, **kwargs: None
        # The production reference manifest is intentionally fixed; this test
        # substitutes hashes only for its private tiny fixture images.
        maint.REFERENCE_IMAGES = {
            "partitions.bin": (5, __import__("hashlib").sha256(b"parts").hexdigest()),
            "boot_app0.bin": (4, __import__("hashlib").sha256(b"boot").hexdigest()),
        }
        return obj

    def test_flash_preflight_failure_performs_no_write(self):
        driver = self._fake_driver(b"bad-image")
        calls = []
        driver._run = lambda *args, **kwargs: calls.append(args) or ""
        with self.assertRaises(RuntimeError):
            driver.execute("flash-app", "0" * 64, None)
        self.assertFalse(any("write_flash" in call for call in calls))

    def test_flash_write_failure_does_not_reset_or_retry(self):
        image = bytearray(32)
        image[0], image[3], image[12] = 0xE9, 0x30, 9
        driver = self._fake_driver(bytes(image))
        calls, resets = [], []
        driver._hard_reset = lambda *args, **kwargs: resets.append(True)
        digest = __import__("hashlib").sha256((Path(driver.release) / "firmware.bin").read_bytes()).hexdigest()
        def run(*args, **kwargs):
            calls.append(args)
            if "write_flash" in args:
                raise RuntimeError("write failed")
            return "Checksum: fake (valid)\n"
        driver._run = run
        with self.assertRaises(RuntimeError):
            driver.execute("flash-app", digest, None)
        self.assertEqual(sum("write_flash" in call for call in calls), 1)
        self.assertFalse(resets)

    def test_unknown_fields_and_approval_rejection_never_reach_transport(self):
        maintenance = FakeMaintenance(result=False)
        ident = put(self.root, {"op": "flash-app", "sha256": "b" * 64,
                                "approved": True})
        self.assertTrue(queue.process_one(self.root, FakeConnect(), maintenance))
        self.assertFalse(result(self.root, ident)["ok"])
        self.assertFalse(maintenance.calls)

        maintenance = FakeMaintenance(error=PermissionError("approval rejected"))
        ident = put(self.root, {"op": "reset"})
        self.assertTrue(queue.process_one(self.root, FakeConnect(), maintenance))
        self.assertFalse(result(self.root, ident)["ok"])
        self.assertEqual(maintenance.calls, [("reset", None)])

    def test_transport_failure_is_recorded_and_claim_is_not_replayed(self):
        maintenance = FakeMaintenance(error=OSError("transport unavailable"))
        ident = put(self.root, {"op": "probe"})
        self.assertTrue(queue.process_one(self.root, FakeConnect(), maintenance))
        self.assertIn("transport unavailable", result(self.root, ident)["error"])
        self.assertFalse(queue.process_one(self.root, FakeConnect(), maintenance))


if __name__ == "__main__":
    unittest.main()
