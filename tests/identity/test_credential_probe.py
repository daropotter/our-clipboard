import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from credential_probe import BUS, OWNER_FILE, SERVICE, _call, record_owner, snapshot


class CredentialProbeTests(unittest.TestCase):
    def setUp(self):
        self.environment = patch.dict(os.environ, {
            "OUR_CLIPBOARD_PRIVATE_KEYRING_BUS": "1",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/private-test-only",
        }, clear=True)
        self.environment.start()
        self.addCleanup(self.environment.stop)

    @staticmethod
    def fixture(locked="false", alias="/org/freedesktop/secrets/collection/login", changed=False):
        queries = []
        owners = iter(["(':1.2',)", "(':1.3',)" if changed else "(':1.2',)"])
        def call(destination, path, method, *args):
            queries.append((destination, method))
            if method.endswith(".NameHasOwner"):
                return "(true,)"
            if method.endswith(".GetNameOwner"):
                return next(owners)
            if method.endswith(".ReadAlias"):
                return "(objectpath '" + alias + "',)"
            if method.endswith(".Get"):
                return "(<" + locked + ">,)"
            raise AssertionError("Unexpected credential operation")
        return call, queries

    def test_locked_unlocked_missing_and_owner_replacement_are_distinct(self):
        for locked, alias, changed, expected in [
            ("false", "/org/freedesktop/secrets/collection/login", False, "unlocked"),
            ("true", "/org/freedesktop/secrets/collection/login", True, "locked"),
            ("false", "/", False, "missing"),
        ]:
            with self.subTest(expected=expected):
                call, queries = self.fixture(locked, alias, changed)
                self.assertEqual(snapshot(call), {"private_fixture": True, "service": "present",
                                                 "collection": expected, "owner_changed": changed,
                                                 "unlock_owner": "unknown"})
                for destination, method in queries:
                    if destination != BUS:
                        self.assertTrue(destination.startswith(":"))
                    self.assertNotIn(method, ["org.freedesktop.Secret.Service.Unlock",
                                             "org.freedesktop.Secret.Item.GetSecret"])
                    self.assertNotEqual(destination, SERVICE)

    def test_missing_service_and_failed_probe_are_not_reported_as_unlocked(self):
        absent = Mock(return_value="(false,)")
        self.assertEqual(snapshot(absent)["service"], "absent")
        absent.assert_called_once()
        for response in [None, "SECRET-DO-NOT-ECHO", "(invalid,)"]:
            result = snapshot(Mock(return_value=response))
            self.assertEqual(result["service"], "unknown")
            self.assertNotIn("SECRET", str(result))
        self.assertEqual(snapshot(Mock(side_effect=OSError()))["service"], "unknown")

    def test_personal_or_nonlocal_bus_is_never_queried(self):
        for variable, value in [("OUR_CLIPBOARD_PRIVATE_KEYRING_BUS", ""),
                                ("DBUS_SESSION_BUS_ADDRESS", "tcp:host=localhost"),
                                ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/private;tcp:host=localhost")]:
            with patch.dict(os.environ, {variable: value}):
                call = Mock(side_effect=AssertionError("Unexpected bus access"))
                self.assertFalse(snapshot(call)["private_fixture"])
                call.assert_not_called()

    def owner_file(self, content=None):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "keyring-owner"
        if content is not None:
            path.write_bytes(content)
        os.environ[OWNER_FILE] = str(path)
        return path

    def test_owner_since_unlock_is_same_replaced_or_unknown(self):
        for recorded, changed, expected in [(b":1.2", False, "same"), (b":1.9", False, "replaced"),
                                            (b":1.2", True, "replaced"), (b"", False, "unknown"),
                                            (b"SECRET-DO-NOT-ECHO", False, "unknown"),
                                            (b":1.2\n", False, "unknown"), (b"\xff", False, "unknown"),
                                            (b":1." + b"2" * 80, False, "unknown")]:
            with self.subTest(recorded=recorded, changed=changed):
                self.owner_file(recorded)
                result = snapshot(self.fixture(changed=changed)[0])
                self.assertEqual(result["unlock_owner"], expected)
                self.assertNotIn("SECRET", str(result))
                self.assertNotIn(":1.", str(result))

    def test_vanished_owner_is_missing_only_with_a_record(self):
        self.owner_file(b":1.2")
        absent = Mock(return_value="(false,)")
        self.assertEqual(snapshot(absent)["unlock_owner"], "missing")
        absent.assert_called_once()
        self.assertEqual(snapshot(Mock(return_value=None))["unlock_owner"], "unknown")
        path = self.owner_file()
        self.assertEqual(snapshot(Mock(return_value="(false,)"))["unlock_owner"], "unknown")
        os.mkfifo(path)
        self.assertEqual(snapshot(Mock(return_value="(false,)"))["unlock_owner"], "unknown")

    def test_owner_is_recorded_privately_once_the_name_is_owned(self):
        path = self.owner_file()
        replies = iter(["(false,)", "(true,)", None, "(true,)", "(':1.2',)"])
        methods = []
        def call(destination, object_path, method, *args):
            self.assertEqual(destination, BUS)  # Never a call that could activate the service.
            methods.append(method)
            return next(replies)
        self.assertTrue(record_owner(call, sleep=lambda seconds: None))
        self.assertEqual(path.read_text(), ":1.2")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(methods), 5)
        replacement = iter(["(true,)", "(':1.3',)"])
        self.assertFalse(record_owner(lambda *args: next(replacement)))
        self.assertEqual(path.read_text(), ":1.2")

    def test_recording_fails_closed_after_a_bounded_wait(self):
        for response in ["(false,)", None, "SECRET-DO-NOT-ECHO"]:
            with self.subTest(response=response):
                path = self.owner_file()
                clock = iter([0.0, 1.0, 5.0])
                self.assertFalse(record_owner(Mock(return_value=response), clock=lambda: next(clock),
                                              sleep=lambda seconds: None))
                self.assertFalse(path.exists())

    def test_recording_requires_a_private_bus_and_a_target(self):
        call = Mock(side_effect=AssertionError("Unexpected bus access"))
        self.assertFalse(record_owner(call))
        path = self.owner_file()
        with patch.dict(os.environ, {"DBUS_SESSION_BUS_ADDRESS": "tcp:host=localhost"}):
            self.assertFalse(record_owner(call))
        call.assert_not_called()
        self.assertFalse(path.exists())

    def test_subprocess_is_bounded_and_does_not_forward_output_on_failure(self):
        for effect in [OSError(), subprocess.TimeoutExpired("gdbus", 3)]:
            with patch("credential_probe.subprocess.run", side_effect=effect):
                self.assertIsNone(_call(":1.2", "/", "test"))
        for code, stdout in [(1, "SECRET-DO-NOT-ECHO"), (0, "x" * 4097)]:
            with patch("credential_probe.subprocess.run", return_value=Mock(returncode=code, stdout=stdout)) as run:
                self.assertIsNone(_call(":1.2", "/", "test"))
                self.assertEqual(run.call_args.kwargs["timeout"], 3)
                self.assertTrue(run.call_args.kwargs["capture_output"])


if __name__ == "__main__":
    unittest.main()
