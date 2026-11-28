import importlib.util
import hashlib
import json
import os
import stat
import tempfile
import uuid
import unittest
from pathlib import Path

SCRIPT = Path(__file__).parents[1] / "scripts" / "usb-queue.py"
spec = importlib.util.spec_from_file_location("usb_queue_under_test", SCRIPT)
queue = importlib.util.module_from_spec(spec)
spec.loader.exec_module(queue)


class FakeSession:
    def __init__(self, lines=("CRCTL OK PONG",), error=None):
        self.lines, self.error, self.calls = list(lines), error, []

    def exchange(self, commands, timeout=1.5, emit=None):
        self.calls.append((list(commands), timeout))
        for line in self.lines:
            if emit:
                emit(line)
        if self.error:
            raise self.error


def request(root, commands=("PING",), *, ident=None, timeout=1.5):
    ident = ident or uuid.uuid4().hex
    (root / "inbox" / (ident + ".json")).write_text(
        json.dumps({"id": ident, "commands": list(commands), "timeout": timeout})
    )
    return ident


def result(root, ident):
    return json.loads((root / "results" / (ident + ".json")).read_text())


class QueueTests(unittest.TestCase):
  def _flash_fixture(self, td, **changes):
    project = Path(td)
    (project / ".usb-release").mkdir()
    firmware = b"unit-test app image"
    (project / ".usb-release" / "firmware.bin").write_bytes(firmware)
    queue_root = project / ".usb-queue"
    queue.setup(queue_root)
    ident = uuid.uuid4().hex
    record = {"id": ident, "sha256": hashlib.sha256(firmware).hexdigest(),
              "mac": queue.EXPECTED_MAC, "offset": queue.FLASH_APP_OFFSET,
              "expires_at": 1060}
    record.update(changes)
    approval = queue_root / "approvals" / (ident + ".json")
    approval.write_text(json.dumps(record))
    approval.chmod(0o600)
    return project, ident, record, approval

  def test_flash_approval_is_bound_private_and_consumed_once(self):
    with tempfile.TemporaryDirectory() as td:
        project, ident, record, approval = self._flash_fixture(td)
        messages = []
        assert queue._approve_flash(ident, record["sha256"], messages.append,
                                    project=project, now=1000)
        assert not approval.exists()
        assert not queue._approve_flash(ident, record["sha256"], messages.append,
                                        project=project, now=1000)

  def test_flash_approval_rejects_mismatch_expiry_extra_fields_and_bad_mode(self):
    cases = ({"id": uuid.uuid4().hex}, {"expires_at": 1601},
             {"approved": True}, {"offset": "0x10000"}, {"offset": 65536.0})
    for changes in cases:
        with tempfile.TemporaryDirectory() as td:
            project, ident, record, approval = self._flash_fixture(td, **changes)
            assert not queue._approve_flash(ident, record["sha256"], lambda _: None,
                                            project=project, now=1000)
            assert approval.exists()
    with tempfile.TemporaryDirectory() as td:
        project, ident, record, approval = self._flash_fixture(td)
        approval.chmod(0o644)
        assert not queue._approve_flash(ident, record["sha256"], lambda _: None,
                                        project=project, now=1000)
        assert approval.exists()

  def test_round_trip_id_lines_and_reusable_session(self):
    with tempfile.TemporaryDirectory() as td:
        root = Path(td); queue.setup(root)
        ident = request(root, ("PING", "STATE"))
        session = FakeSession(("CRCTL OK PONG", "CRCTL OK STATE screen=scan"))
        assert queue.process_one(root, connect=lambda: session)
        out = result(root, ident)
        assert out["id"] == ident and out["ok"] is True
        assert out["lines"] == session.lines
        assert session.calls == [(["PING", "STATE"], 1.5)]


  def test_timeout_preserves_partial_output_and_no_replay(self):
    with tempfile.TemporaryDirectory() as td:
        root = Path(td); queue.setup(root); ident = request(root)
        session = FakeSession(("CRCTL OK PARTIAL",), TimeoutError("timed out"))
        assert queue.process_one(root, connect=lambda: session)
        out = result(root, ident)
        assert out["ok"] is False and "timed out" in out["error"]
        assert out["lines"] == ["CRCTL OK PARTIAL"]
        assert queue.process_one(root, connect=lambda: (_ for _ in ()).throw(AssertionError("replay"))) is False


  def test_malformed_and_over_limit_requests_do_not_touch_transport(self):
    with tempfile.TemporaryDirectory() as td:
        root = Path(td); queue.setup(root); touched = []
        ident = uuid.uuid4().hex
        (root / "inbox" / (ident + ".json")).write_text(json.dumps({"id": "wrong", "commands": ["PING"]}))
        assert queue.process_one(root, connect=lambda: touched.append(True)); assert not touched
        ident = request(root, ["PING"] * (queue.MAX_COMMANDS + 1))
        assert queue.process_one(root, connect=lambda: touched.append(True)); assert not touched
        ident = request(root, timeout=99)
        assert queue.process_one(root, connect=lambda: touched.append(True)); assert not touched


  def test_symlink_and_fifo_are_not_consumed(self):
    with tempfile.TemporaryDirectory() as td:
        root = Path(td); queue.setup(root)
        ident = uuid.uuid4().hex; target = root / "target.json"
        target.write_text(json.dumps({"id": ident, "commands": ["PING"]}))
        os.symlink(target, root / "inbox" / (ident + ".json"))
        fifo = root / "inbox" / (uuid.uuid4().hex + ".json"); os.mkfifo(fifo)
        assert queue.process_one(root, connect=lambda: (_ for _ in ()).throw(AssertionError("unsafe open"))) is True
        assert queue.process_one(root, connect=lambda: (_ for _ in ()).throw(AssertionError("unsafe open"))) is True
        assert result(root, ident)["ok"] is False
        # The queue may quarantine the link, but must never follow it or invoke USB.
        assert target.exists()
        # Unsafe non-regular entries are quarantined without transport access.


if __name__ == "__main__":
    unittest.main()
