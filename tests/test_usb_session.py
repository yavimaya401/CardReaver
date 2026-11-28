"""Fake-serial regression tests for the persistent USB client."""
import importlib.util
import pathlib
import types
import unittest
from collections import deque


SCRIPT = pathlib.Path(__file__).parents[1] / "scripts" / "usb-control.py"
SPEC = importlib.util.spec_from_file_location("usb_control", SCRIPT)
usb = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(usb)


class FakeSerial:
    instances = []
    response_for = None

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.incoming = deque()
        self.writes = []
        self.opened = False
        self.closed = False
        self.dtr = self.rts = None
        type(self).instances.append(self)

    def open(self):
        self.opened = True

    def close(self):
        self.closed = True

    def write(self, payload):
        self.writes.append(payload)
        if type(self).response_for is not None:
            response = type(self).response_for(payload)
            if response:
                self.incoming.extend(response)
        return len(payload)

    def read(self, size):
        return bytes([self.incoming.popleft()]) if self.incoming else b""


class UsbSessionTests(unittest.TestCase):
    def setUp(self):
        FakeSerial.instances.clear()
        FakeSerial.response_for = None
        usb.serial = types.SimpleNamespace(Serial=FakeSerial, SerialException=OSError)

    def test_two_requests_share_one_open(self):
        FakeSerial.response_for = lambda _: b"CRCTL OK PONG\n" if len(FakeSerial.instances[-1].writes) == 1 else b"CRCTL OK STATE ready\n"
        session = usb.Session("/dev/fake")
        seen = []
        session.exchange(["PING"], emit=seen.append)
        session.exchange(["STATE"], emit=seen.append)
        self.assertEqual(len(FakeSerial.instances), 1)
        self.assertEqual(FakeSerial.instances[0].writes, [b"PING\n", b"STATE\n"])
        self.assertEqual(seen, ["CRCTL OK PONG", "CRCTL OK STATE ready"])
        session.close()

    def test_initial_boot_log_is_allowed_during_first_ping(self):
        FakeSerial.response_for = lambda _: b"[CardReaver] boot; starting\nCRCTL OK PONG\n"
        session = usb.Session("/dev/fake")
        seen = []
        session.exchange(["PING"], emit=seen.append)
        self.assertEqual(seen, ["[CardReaver] boot; starting", "CRCTL OK PONG"])
        session.close()

    def test_timeout_does_not_replay_command(self):
        session = usb.Session("/dev/fake")
        with self.assertRaisesRegex(RuntimeError, "no CRCTL reply"):
            session.exchange(["PING"], timeout=0.01)
        self.assertEqual(FakeSerial.instances[0].writes, [b"PING\n"])
        session.close()


if __name__ == "__main__":
    unittest.main()
