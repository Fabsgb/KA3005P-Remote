#!/usr/bin/env python3
"""Quick unittest tests for app.py with a security focus.

Run: python -m unittest -v test_app.py      (from the app.py directory)
Requires: fastapi, httpx, argon2-cffi, pyserial, uvicorn, colorama
Real hardware is never accessed (PSU/serial are mocked), and all
files (config/auth/recordings) are placed in a temporary directory.
"""
#
# Copyright (C) 2026  Fabsgb (https://github.com/Fabsgb, https://codeberg.org/Fabsgb)
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as
# published by the Free Software Foundation, either version 3 of the
# License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#
import sys
import tempfile
import types
import unittest
from io import StringIO
from pathlib import Path
from threading import Thread
from unittest import mock

# fabs_lib_common is a private library -> stub it if unavailable
try:
    import fabs_lib_common  # noqa: F401
except ImportError:
    stub = types.ModuleType("fabs_lib_common")
    stub.log_event = lambda *a, **k: None
    sys.modules["fabs_lib_common"] = stub

# Works with the tests beside app.py or in tests/.
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
from argon2 import PasswordHasher
from fastapi import HTTPException
from fastapi.testclient import TestClient

import app as A

# Folder of app.py, no matter whether the tests lie beside it or in tests/.
ROOT = Path(A.__file__).resolve().parent

PW = "correct-horse-battery"
FAST_HASHER = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)


def fake_request(host="127.0.0.1", headers=None):
    r = mock.Mock()
    r.client = types.SimpleNamespace(host=host)
    r.headers = headers or {}
    return r


class Base(unittest.TestCase):
    """Isolated app state + TestClient as 'localhost'."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.saved = {
            k: getattr(A, k)
            for k in ("AUTH", "AUTH_PATH", "REC_DIR", "SETTINGS_PATH", "THROTTLE")
        }
        self.saved_cfg = dict(A.CFG)
        A.AUTH, A.AUTH_PATH = None, t / "auth.json"
        A.REC_DIR, A.SETTINGS_PATH = t / "rec", t / "config.json"
        A.THROTTLE = A.Throttle(5, 30, 900)
        A.SESSIONS.clear()
        A.CFG.clear()
        A.CFG.update(
            allow_any=False, nets=[A.ip_network("127.0.0.0/8")], hosts=set(),
            proxies=[], proxy_header="X-Forwarded-For", vmax=30.0, imax=5.0,
            read_only=False, no_login=False, sample_ms=250, history_s=300, session_s=3600,
            secure_cookie=False, serial=None, baud=9600, gap=0.05,
        )
        p = mock.patch.object(A, "make_hasher", return_value=FAST_HASHER)
        p.start()
        self.addCleanup(p.stop)
        self.c = TestClient(A.app, base_url="http://localhost", client=("127.0.0.1", 5000))

    def tearDown(self):
        for k, v in self.saved.items():
            setattr(A, k, v)
        A.CFG.clear()
        A.CFG.update(self.saved_cfg)
        self.tmp.cleanup()

    def login(self, client=None, user="fabs", pw=PW, code=None):
        body = {"username": user, "password": pw,
                "setup_token": A.SETUP_TOKEN if code is None else code}
        return (client or self.c).post("/api/login", json=body)


class TestLoginAndSession(Base):
    def test_all_api_endpoints_need_login(self):
        for method, path in [
            ("get", "/api/state"), ("get", "/api/history"), ("get", "/api/slots"),
            ("get", "/api/record/files"), ("get", "/api/record/download?name=x"),
            ("post", "/api/set"), ("post", "/api/output"), ("post", "/api/flags"),
            ("post", "/api/protection"), ("post", "/api/settings"),
            ("post", "/api/slots"), ("post", "/api/record/start"),
            ("post", "/api/record/stop"), ("post", "/api/logout"),
        ]:
            with self.subTest(path=path):
                r = getattr(self.c, method)(path, **({"json": {}} if method == "post" else {}))
                self.assertEqual(r.status_code, 401)

    def test_docs_and_openapi_disabled(self):
        for path in ("/docs", "/redoc", "/openapi.json"):
            self.assertEqual(self.c.get(path).status_code, 401)  # not public
        self.login()
        for path in ("/docs", "/redoc", "/openapi.json"):
            self.assertEqual(self.c.get(path).status_code, 404)

    def test_first_login_only_from_localhost(self):
        remote = TestClient(A.app, base_url="http://192.168.178.50",
                            client=("192.168.178.50", 5000))
        A.CFG["nets"] = [A.ip_network("192.168.178.0/24"), A.ip_network("127.0.0.0/8")]
        self.assertEqual(self.login(remote).status_code, 403)
        self.assertIsNone(A.AUTH)

    def test_first_login_needs_setup_code(self):
        for code in ("", "wrong", "ä" * 10):
            with self.subTest(code=code):
                self.assertEqual(self.login(code=code).status_code, 403)
        self.assertIsNone(A.AUTH)

    def test_proxy_looking_like_localhost_cannot_create_account(self):
        # nginx default: peer and Host are both loopback for a remote client
        r = self.c.post("/api/login", json={"username": "evil", "password": PW},
                        headers={"host": "127.0.0.1:8000"})
        self.assertEqual(r.status_code, 403)
        self.assertIsNone(A.AUTH)

    def test_setup_code_not_needed_after_setup(self):
        self.login()
        self.assertEqual(self.login(code="").status_code, 200)

    def test_first_login_creates_account_and_hash_is_argon2(self):
        r = self.login()
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["created"])
        self.assertTrue(A.AUTH["hash"].startswith("$argon2id$"))
        self.assertNotIn(PW, Path(A.AUTH_PATH).read_text())

    def test_short_password_rejected_on_setup(self):
        self.assertEqual(self.login(pw="short").status_code, 422)
        self.assertIsNone(A.AUTH)

    def test_wrong_password_and_wrong_user_same_error(self):
        self.login()
        a = self.login(user="fabs", pw="wrong-password-123")
        b = self.login(user="another", pw=PW)
        self.assertEqual((a.status_code, b.status_code), (401, 401))
        self.assertEqual(a.json(), b.json())  # no user-enumeration leak

    def test_cookie_flags(self):
        r = self.login()
        cookie = r.headers["set-cookie"].lower()
        self.assertIn("httponly", cookie)
        self.assertIn("samesite=strict", cookie)

    def test_secure_flag_when_configured(self):
        A.CFG["secure_cookie"] = True
        self.assertIn("secure", self.login().headers["set-cookie"].lower())

    def test_session_token_not_stored_in_plaintext(self):
        self.login()
        token = self.c.cookies.get(A.COOKIE)
        self.assertTrue(token)
        self.assertNotIn(token, A.SESSIONS)  # only the SHA256 hash is stored

    def test_forged_cookie_rejected(self):
        self.login()
        self.c.cookies.clear()  # remove the real cookie, otherwise httpx sends both
        self.assertEqual(self.c.get("/api/slots").status_code, 401)  # completely without a cookie
        self.c.cookies.set(A.COOKIE, "forged")
        self.assertEqual(self.c.get("/api/slots").status_code, 401)

    def test_expired_session_rejected(self):
        self.login()
        for k in A.SESSIONS:
            A.SESSIONS[k] = 1.0  # long expired
        self.assertEqual(self.c.get("/api/slots").status_code, 401)

    def test_logout_invalidates_session(self):
        self.login()
        self.assertEqual(self.c.get("/api/slots").status_code, 200)
        self.assertEqual(self.c.post("/api/logout", json={}).status_code, 200)
        self.assertEqual(self.c.get("/api/slots").status_code, 401)

    def test_brute_force_lockout_429(self):
        self.login()
        codes = [self.login(pw=f"wrong-{i}-xxxxxxxx").status_code for i in range(8)]
        self.assertEqual(codes[0], 401)
        self.assertIn(429, codes)
        r = self.login(pw=PW)  # even the correct password is blocked during lockout
        self.assertEqual(r.status_code, 429)
        self.assertIn("retry-after", r.headers)

    def test_unicode_normalisation_username_and_password(self):
        # NFKC: full-width characters must behave like normal characters (no duplicate-account trick)
        self.assertEqual(A.clean_username("ｆａｂｓ"), "fabs")
        self.assertEqual(A.clean_password("ｐｗ"), "pw")
        with self.assertRaises(HTTPException):
            A.clean_username("   ")
        with self.assertRaises(HTTPException):
            A.clean_password("x" * 1025)


class TestRequestGuard(Base):
    def setUp(self):
        super().setUp()
        self.login()

    def test_security_headers_everywhere(self):
        for path in ("/api/slots", "/api/missing"):
            r = self.c.get(path)
            self.assertEqual(r.headers["x-frame-options"], "DENY")
            self.assertEqual(r.headers["x-content-type-options"], "nosniff")
            self.assertEqual(r.headers["referrer-policy"], "no-referrer")
            self.assertIn("default-src 'none'", r.headers["content-security-policy"])
            self.assertIn("frame-ancestors 'none'", r.headers["content-security-policy"])
            self.assertEqual(r.headers["cache-control"], "no-store")

    def test_csp_has_no_unsafe_inline_or_eval(self):
        csp = A.SECURITY_HEADERS["Content-Security-Policy"]
        self.assertIn("object-src 'none'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertNotIn("unsafe-eval", csp)
        self.assertNotIn("*", csp)

    def test_post_requires_json_content_type(self):
        r = self.c.post("/api/output", content=b'{"on": true}',
                        headers={"content-type": "text/plain"})
        self.assertEqual(r.status_code, 403)  # blocks CSRF via <form>
        r = self.c.post("/api/output", content=b"on=1",
                        headers={"content-type": "application/x-www-form-urlencoded"})
        self.assertEqual(r.status_code, 403)

    def test_body_size_limit(self):
        big = b'{"x": "' + b"a" * (A.MAX_BODY_BYTES + 1) + b'"}'
        r = self.c.post("/api/logout", content=big,
                        headers={"content-type": "application/json"})
        self.assertEqual(r.status_code, 413)

    def test_transfer_encoding_rejected(self):
        # chunked framing would override a small Content-Length
        r = self.c.post("/api/logout", content=b"{}",
                        headers={"content-type": "application/json",
                                 "content-length": "2", "transfer-encoding": "chunked"})
        self.assertEqual(r.status_code, 411)

    def test_content_length_must_be_numeric(self):
        r = self.c.post("/api/logout", content=b"{}",
                        headers={"content-type": "application/json", "content-length": "abc"})
        self.assertIn(r.status_code, (400, 411))  # h11/httpx may terminate first

    def test_ip_allowlist(self):
        outsider = TestClient(A.app, base_url="http://localhost", client=("8.8.8.8", 1))
        self.assertEqual(outsider.get("/api/auth").status_code, 403)

    def test_dns_rebinding_host_header_blocked(self):
        r = self.c.get("/api/auth", headers={"host": "evil.example.com"})
        self.assertEqual(r.status_code, 403)
        A.CFG["hosts"] = {"evil.example.com"}  # only if explicitly allowed
        self.assertEqual(self.c.get("/api/auth", headers={"host": "evil.example.com"}).status_code, 200)

    def test_extra_fields_rejected(self):
        r = self.c.post("/api/output", json={"on": True, "evil": 1})
        self.assertEqual(r.status_code, 422)  # Strict: extra="forbid"

    def test_no_login_skips_authentication(self):
        A.CFG["no_login"] = True
        A.SESSIONS.clear()
        self.assertTrue(self.c.get("/api/auth").json()["authenticated"])
        self.assertEqual(self.c.get("/api/slots").status_code, 200)
        self.assertEqual(self.login().status_code, 403)


class TestClientIp(unittest.TestCase):
    def setUp(self):
        self.old = dict(A.CFG)
        A.CFG.update(proxies=[A.ip_network("10.0.0.0/8")], proxy_header="X-Forwarded-For")

    def tearDown(self):
        A.CFG.clear()
        A.CFG.update(self.old)

    def test_header_ignored_for_direct_connection(self):
        r = fake_request("203.0.113.9", {"X-Forwarded-For": "127.0.0.1"})
        self.assertEqual(A.client_ip(r), "203.0.113.9")

    def test_spoofed_left_entries_ignored_behind_proxy(self):
        r = fake_request("10.0.0.2", {"X-Forwarded-For": "127.0.0.1, 198.51.100.7"})
        self.assertEqual(A.client_ip(r), "198.51.100.7")  # read from the right

    def test_malformed_proxy_header_fails_closed(self):
        r = fake_request("10.0.0.2", {"X-Forwarded-For": "not-an-ip"})
        self.assertEqual(A.client_ip(r), "?")

    def test_ipv4_mapped_ipv6_normalised(self):
        self.assertEqual(str(A.parse_ip("::ffff:192.168.1.5")), "192.168.1.5")
        self.assertIsNone(A.parse_ip("not-an-ip"))

    def test_is_local_request_needs_local_host_header(self):
        A.CFG["proxies"] = []
        ok = fake_request("127.0.0.1", {"host": "localhost:8000"})
        proxied = fake_request("127.0.0.1", {"host": "psu.example.com"})
        self.assertTrue(A.is_local_request(ok))
        self.assertFalse(A.is_local_request(proxied))  # a local TLS proxy does not count


class TestThrottle(unittest.TestCase):
    def test_lockout_after_free_attempts_and_reset(self):
        t = A.Throttle(free=3, base=10, cap=100)
        self.assertEqual([t.attempt("ip") for _ in range(2)], [0.0, 0.0])
        t.attempt("ip")  # the third attempt triggers lockout
        self.assertGreater(t.attempt("ip"), 0)
        self.assertEqual(t.attempt("other-ip"), 0.0)  # separate per client
        t.reset("ip")
        self.assertEqual(t.attempt("ip"), 0.0)

    def test_backoff_is_capped(self):
        t = A.Throttle(free=1, base=10, cap=50)
        t.attempt("ip")
        t.entries["ip"][0], t.entries["ip"][1] = 50, 0.0
        t.attempt("ip")
        self.assertLessEqual(t.entries["ip"][1] - A.monotonic(), 50 + 0.5)


class TestRecordingFiles(Base):
    def setUp(self):
        super().setUp()
        self.login()
        A.REC_DIR.mkdir(parents=True, exist_ok=True)
        (A.REC_DIR / "recording_20260101_120000.csv").write_text("time_utc\n")
        (Path(self.tmp.name) / "secret.txt").write_text("TOP SECRET")

    def test_path_traversal_blocked(self):
        for name in ("../secret.txt", "..%2fsecret.txt", "/etc/passwd",
                     "recording_20260101_120000.csv/../../secret.txt",
                     "recording_20260101_120000.csv\n", "..\\secret.txt",
                     "recording_20260101_120000.csv.txt"):
            with self.subTest(name=name):
                r = self.c.get("/api/record/download", params={"name": name})
                self.assertEqual(r.status_code, 404)
                self.assertNotIn("TOP SECRET", r.text)

    def test_valid_download_has_safe_headers(self):
        r = self.c.get("/api/record/download", params={"name": "recording_20260101_120000.csv"})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.headers["content-disposition"].startswith("attachment"))
        self.assertTrue(r.headers["content-type"].startswith("text/csv"))

    def test_record_name_regex_strict(self):
        for good in ("recording_20260101_120000.csv", "recording_20260101_120000_2.csv"):
            self.assertTrue(A.REC_NAME.fullmatch(good))
        for bad in ("a.csv", "recording_1_2.csv", "recording_20260101_120000.csv/", "../x.csv"):
            self.assertFalse(A.REC_NAME.fullmatch(bad))

    def test_record_start_validation(self):
        for body in ({"interval_ms": 1}, {"interval_ms": 10**9},
                     {"interval_ms": 1000, "voltage": False, "current": False}):
            with self.subTest(body=body):
                self.assertEqual(self.c.post("/api/record/start", json=body).status_code, 422)

    def test_record_start_stop_and_double_start(self):
        self.assertEqual(self.c.post("/api/record/start", json={"interval_ms": 500}).status_code, 200)
        self.assertEqual(self.c.post("/api/record/start", json={"interval_ms": 500}).status_code, 409)
        self.assertEqual(self.c.post("/api/record/stop", json={}).status_code, 200)
        self.assertFalse(A.REC["active"])


class TestHardwareLimits(Base):
    """Supply commands: limits, read-only mode, and no command injection."""

    def setUp(self):
        super().setUp()
        self.login()
        self.sent = []
        self.psu = mock.Mock()
        self.psu.io.side_effect = lambda cmd, n=0: self.sent.append(cmd) or b""
        for p in (
            mock.patch.object(A, "run", side_effect=lambda fn: fn(self.psu)),
            mock.patch.object(A, "state", return_value={"ok": True}),
        ):
            p.start()
            self.addCleanup(p.stop)

    def test_voltage_and_current_limits(self):
        for body in ({"voltage": 30.01}, {"voltage": -0.1}, {"current": 5.01},
                     {"voltage": 1e308}, {"voltage": "abc"}, {}):
            with self.subTest(body=body):
                self.assertEqual(self.c.post("/api/set", json=body).status_code, 422)
        self.assertEqual(self.sent, [])  # nothing sent to the device

    def test_software_limit_lower_than_hardware(self):
        A.CFG["vmax"] = 12.0
        self.assertEqual(self.c.post("/api/set", json={"voltage": 12.5}).status_code, 422)
        self.assertEqual(self.c.post("/api/set", json={"voltage": 12.0}).status_code, 200)

    def test_nan_and_inf_rejected(self):
        for v in ("NaN", "Infinity", "-Infinity"):
            r = self.c.post("/api/set", content=f'{{"voltage": {v}}}',
                            headers={"content-type": "application/json"})
            self.assertGreaterEqual(r.status_code, 400)
        with self.assertRaises(HTTPException):
            A.checked("V", float("nan"), 30, "V", 2)
        with self.assertRaises(HTTPException):
            A.checked("V", float("inf"), 30, "V", 2)

    def test_command_format_exact(self):
        self.c.post("/api/set", json={"voltage": 5.0, "current": 1.5})
        self.assertEqual(self.sent, ["VSET1:05.00", "ISET1:1.500"])

    def test_flags_only_whitelisted_commands(self):
        self.c.post("/api/flags", json={"ovp": True, "beep": False})
        self.assertEqual(sorted(self.sent), ["BEEP0", "OVP1"])
        self.assertEqual(self.c.post("/api/flags", json={"ovp": "OUT1;VSET1:30"}).status_code, 422)
        self.assertEqual(self.c.post("/api/flags", json={"cmd": "OUT1"}).status_code, 422)

    def test_protection_limits(self):
        self.assertEqual(self.c.post("/api/protection", json={"ovp_value": 31}).status_code, 422)
        self.assertEqual(self.c.post("/api/protection", json={"ocp_value": 5.5}).status_code, 422)

    def test_read_only_blocks_all_writes(self):
        A.CFG["read_only"] = True
        for path, body in (("/api/set", {"voltage": 1}), ("/api/output", {"on": True}),
                           ("/api/flags", {"ovp": True}), ("/api/protection", {"ovp_value": 1})):
            with self.subTest(path=path):
                self.assertEqual(self.c.post(path, json=body).status_code, 403)
        self.assertEqual(self.sent, [])

    def test_output_needs_real_bool(self):
        self.assertEqual(self.c.post("/api/output", json={"on": "maybe"}).status_code, 422)
        self.assertEqual(self.c.post("/api/output", json={}).status_code, 422)

    def test_sample_ms_range(self):
        for v in (99, 5001, -1):
            self.assertEqual(self.c.post("/api/settings", json={"sample_ms": v}).status_code, 422)
        self.assertEqual(self.c.post("/api/settings", json={"sample_ms": 500}).status_code, 200)


class TestSupplyBehaviour(Base):
    """Output limits, saved protection thresholds and locking."""

    def setUp(self):
        super().setUp()
        self.login()
        for name, value in (("ACTIVE_SLOT", "default"),
                            ("SLOTS", {"default": {"name": "Default", "settings": {}}}),
                            ("SAVED_SETTINGS", {})):
            p = mock.patch.object(A, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.sent = []
        self.setpoints = {"VSET1?": b"05.00", "ISET1?": b"0.500"}

        def io(cmd, n=0):
            self.sent.append(cmd)
            return self.setpoints.get(cmd, b"")

        psu = mock.Mock()
        psu.io.side_effect = io
        for p in (
            mock.patch.object(A, "run", side_effect=lambda fn: fn(psu)),
            mock.patch.object(A, "state", return_value={"ok": True}),
            mock.patch.dict(A.PROT, {"ovp": None, "ocp": None}),
        ):
            p.start()
            self.addCleanup(p.stop)

    def output(self, on):
        return self.c.post("/api/output", json={"on": on})

    def test_output_on_within_limits(self):
        self.assertEqual(self.output(True).status_code, 200)
        self.assertEqual(self.sent[-1], "OUT1")

    def test_output_on_refused_above_limits(self):
        for limit in ({"vmax": 4.0}, {"imax": 0.4}):
            with self.subTest(limit=limit):
                A.CFG.update(vmax=30.0, imax=5.0)
                A.CFG.update(limit)
                self.assertEqual(self.output(True).status_code, 422)
                self.assertNotIn("OUT1", self.sent)

    def test_output_off_always_possible(self):
        A.CFG["vmax"] = 1.0
        self.assertEqual(self.output(False).status_code, 200)
        self.assertEqual(self.sent, ["OUT0"])

    PROFILE = {"voltage": 5.0, "current": 0.5, "ovp": True, "ocp": False,
               "beep": True, "ovp_value": 20.0, "ocp_value": 4.0}

    def restore(self, profile):
        A.SAVED_SETTINGS = profile
        replies = {"VSET1?": b"05.00", "ISET1?": b"0.500",
                   "STATUS?": bytes([128 | 16])}  # OVP on, beeper on
        A.restore_settings(mock.Mock(
            io=lambda cmd, n=0: self.sent.append(cmd) or replies.get(cmd, b"")))
        return [c for c in self.sent if "?" not in c]

    def test_matching_profile_only_writes_thresholds(self):
        self.assertEqual(self.restore(self.PROFILE), ["OVP1:20.00", "OCP1:4.000"])
        self.assertEqual(A.PROT, {"ovp": 20.0, "ocp": 4.0})

    def test_differing_profile_is_not_loaded(self):
        for change in ({"voltage": 12.0}, {"current": 1.0}, {"ovp": False},
                       {"ocp": True}, {"beep": False}):
            with self.subTest(change=change):
                A.PROT.update(ovp=9.0, ocp=1.0)
                self.assertEqual(self.restore({**self.PROFILE, **change}), [])
                self.assertEqual(A.PROT, {"ovp": None, "ocp": None})

    def test_unverifiable_profile_is_not_loaded(self):
        self.assertEqual(self.restore({"ovp_value": 20.0}), [])

    def apply(self, settings):
        self.sent.clear()
        A.apply_settings(mock.Mock(
            io=lambda cmd, n=0: self.sent.append(cmd) or self.setpoints.get(cmd, b"")),
            settings)
        return [c for c in self.sent if "?" not in c]

    def test_rising_setpoint_writes_the_threshold_first(self):
        sent = self.apply({"voltage": 12.0, "current": 2.0,
                           "ovp_value": 13.0, "ocp_value": 2.5})
        self.assertEqual(sent, ["OVP1:13.00", "VSET1:12.00", "OCP1:2.500", "ISET1:2.000"])

    def test_falling_setpoint_writes_the_threshold_last(self):
        sent = self.apply({"voltage": 3.3, "current": 0.2,
                           "ovp_value": 4.0, "ocp_value": 0.3})
        self.assertEqual(sent, ["VSET1:3.30", "OVP1:4.00", "ISET1:0.200", "OCP1:0.300"])

    def test_protection_off_first_and_on_last(self):
        sent = self.apply({"voltage": 12.0, "ovp": True, "ocp": False, "beep": True})
        self.assertEqual(sent, ["OCP0", "VSET1:12.00", "OVP1", "BEEP1"])

    def test_output_on_waits_for_write_lock_but_off_does_not(self):
        done = []
        t = Thread(target=lambda: done.append(self.output(True).status_code))
        with A.WRITE_LOCK:
            self.assertEqual(self.output(False).status_code, 200)
            t.start()
            t.join(0.5)
            self.assertTrue(t.is_alive())
            self.assertNotIn("OUT1", self.sent)
        t.join(5)
        self.assertEqual(done, [200])

    def slot(self, action, **body):
        return self.c.post("/api/slots", json={"action": action, **body})

    def test_changes_are_not_saved_automatically(self):
        for path, body in (("/api/set", {"voltage": 3}), ("/api/flags", {"ovp": True}),
                           ("/api/protection", {"ovp_value": 6}),
                           ("/api/settings", {"sample_ms": 500})):
            self.assertEqual(self.c.post(path, json=body).status_code, 200)
        self.assertEqual(A.SLOTS["default"]["settings"], {})
        self.assertFalse(A.SETTINGS_PATH.exists())

    def test_save_button_writes_the_selected_slot(self):
        A.SLOTS = {**A.SLOTS, "b": {"name": "B", "settings": {"ovp_value": 7.0}}}
        state = {"vset": 3.0, "iset": 0.2, "ovp": True, "ocp": False, "beep": False}
        with mock.patch.dict(A.DATA, {"state": state, "error": None}):
            self.assertEqual(self.slot("save", slot_id="b").status_code, 200)
        saved = A.load_slots(A.SETTINGS_PATH, 30, 5)
        self.assertEqual(saved[0], "b")
        self.assertEqual(saved[1]["b"]["settings"]["voltage"], 3.0)
        self.assertEqual(saved[1]["b"]["settings"]["ovp_value"], 7.0)
        self.assertEqual(saved[1]["default"]["settings"], {})

    def test_load_works_on_the_active_slot(self):
        A.SLOTS = {"default": {"name": "Default", "settings": {"voltage": 3.0}}}
        self.assertEqual(self.slot("switch", slot_id="default").status_code, 200)
        self.assertIn("VSET1:3.00", self.sent)

    def test_delete_never_writes_to_the_supply(self):
        A.SLOTS = {**A.SLOTS, "b": {"name": "B", "settings": {"voltage": 9.0}}}
        self.assertEqual(self.slot("delete", slot_id="default").status_code, 200)
        self.assertEqual(self.sent, [])
        self.assertEqual(A.ACTIVE_SLOT, "b")


class TestStartupTls(unittest.TestCase):
    def test_refuses_plain_http_on_network_address(self):
        for bind in ("0.0.0.0", "::", "192.168.178.99"):
            with self.subTest(bind=bind), \
                    mock.patch.object(sys, "argv", ["app.py", "--bind", bind]), \
                    mock.patch.object(sys, "stderr", new_callable=StringIO) as err, \
                    mock.patch.object(A, "uvicorn_run") as run:
                with self.assertRaises(SystemExit):
                    A.main()
                self.assertIn("Refusing unencrypted HTTP", err.getvalue())
                run.assert_not_called()


class TestSlots(Base):
    def setUp(self):
        super().setUp()
        self.login()
        A.ACTIVE_SLOT = "default"
        A.SLOTS = {"default": {"name": "Default", "settings": {}}}
        A.SAVED_SETTINGS = {}
        # "create" stores what the supply is set to, so there must be a reading
        state = {"vset": 3.0, "iset": 0.2, "ovp": True, "ocp": False, "beep": False}
        p = mock.patch.dict(A.DATA, {"state": state, "error": None})
        p.start()
        self.addCleanup(p.stop)

    def post(self, **body):
        return self.c.post("/api/slots", json=body)

    def test_invalid_action_and_unknown_slot(self):
        self.assertEqual(self.post(action="drop table").status_code, 422)
        self.assertEqual(self.post(action="switch", slot_id="../../etc").status_code, 404)

    def test_name_validation_and_duplicates(self):
        self.assertEqual(self.post(action="create", name="   ").status_code, 422)
        self.assertEqual(self.post(action="create", name="x" * 41).status_code, 422)
        self.assertEqual(self.post(action="create", name="Default").status_code, 409)
        self.assertEqual(self.post(action="create", name="dEfAuLt").status_code, 409)
        self.assertEqual(self.post(action="create", name="Test").status_code, 200)

    def test_cannot_delete_last_slot(self):
        self.assertEqual(self.post(action="delete", slot_id="default").status_code, 409)

    def test_names_are_json_data_not_markup(self):
        r = self.post(action="create", name="<img src=x onerror=alert(1)>")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.headers["content-type"].startswith("application/json"))


class TestConfigValidation(unittest.TestCase):
    P = Path("config.json")

    def v(self, s):
        return A.validate_settings(s, self.P, 30.0, 5.0)

    def test_valid_roundtrip(self):
        self.assertEqual(self.v({"voltage": 5.123, "beep": True})["voltage"], 5.12)

    def test_repairs_threshold_stored_as_flag(self):
        s = self.v({"ocp": 0.5, "ovp": 6})
        self.assertEqual(s, {"ocp": True, "ocp_value": 0.5, "ovp": True, "ovp_value": 6})

    def test_rejects_unknown_keys_and_wrong_types(self):
        for bad in ({"evil": 1}, {"voltage": "5"}, {"voltage": True}, {"beep": 1},
                    {"sample_ms": 50}, {"sample_ms": 250.5}, {"voltage": 31},
                    {"current": -1}, {"voltage": float("nan")}, []):
            with (
                self.subTest(bad=bad),
                self.assertRaises((ValueError, TypeError)),
            ):
                self.v(bad)

    def test_slots_validation(self):
        mk = lambda **kw: {"active_slot": "a", "slots": {"a": {"name": "A", "settings": {}}}, **kw}
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "c.json"
            import json
            for data in (mk(extra=1), {"active_slot": "zz", "slots": {"a": {"name": "A", "settings": {}}}},
                         {"active_slot": "a", "slots": {}},
                         {"active_slot": "a", "slots": {"a": {"name": "A", "settings": {}},
                                                       "b": {"name": "a", "settings": {}}}}):
                f.write_text(json.dumps(data))
                with self.subTest(data=data), self.assertRaises(ValueError):
                    A.load_slots(f, 30, 5)
            f.write_text("{broken")
            with self.assertRaises(ValueError):
                A.load_slots(f, 30, 5)
            f.write_text(json.dumps(mk()))
            self.assertEqual(A.load_slots(f, 30, 5)[0], "a")

    def test_broken_config_only_raises_value_error(self):
        """main() turns ValueError into a clean message; anything else is a traceback."""
        import json
        slot = lambda name="A", settings=None: {"active_slot": "a", "slots": {
            "a": {"name": name, "settings": {} if settings is None else settings}}}
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "c.json"
            for data in (slot(settings=[]), slot(settings="x"), slot(name="\ud800"),
                         slot(settings={"voltage": 10**400}), [], "x", None):
                f.write_text(json.dumps(data))
                with self.subTest(data=str(data)[:60]), self.assertRaises(ValueError):
                    A.load_slots(f, 30, 5)

    def test_missing_config_gives_defaults(self):
        self.assertEqual(A.load_slots(Path("/missing/file.json"), 30, 5)[0], "default")


class TestAuthFile(Base):
    def test_auth_file_permissions_and_validation(self):
        A.write_auth({"username": "u", "hash": FAST_HASHER.hash("x"), "created": 1})
        if sys.platform != "win32":
            self.assertEqual(A.AUTH_PATH.stat().st_mode & 0o777, 0o600)
        self.assertEqual(A.load_auth(A.AUTH_PATH)["username"], "u")

    def test_corrupt_auth_file_rejected(self):
        import json
        for data in ('{"username": "u"}', json.dumps({"username": "u", "hash": "plaintext", "created": 1}),
                     json.dumps({"username": "u", "hash": FAST_HASHER.hash("x"), "created": 1, "admin": True}),
                     "[]", "{broken"):
            A.AUTH_PATH.write_text(data)
            with self.subTest(data=data[:30]), self.assertRaises(ValueError):
                A.load_auth(A.AUTH_PATH)

    def test_missing_auth_file_means_setup_mode(self):
        self.assertIsNone(A.load_auth(Path(self.tmp.name) / "missing.json"))


class TestParsingHelpers(unittest.TestCase):
    def test_num_parses_and_rejects_garbage(self):
        self.assertEqual(A.num(b"05.00\r\n"), 5.0)
        with self.assertRaises(A.Bad):
            A.num(b"\xff\xfe")
        with self.assertRaises(A.Bad):
            A.num(b"abc")

    def test_is_ip_and_request_host(self):
        self.assertTrue(A.is_ip("192.168.178.99"))
        self.assertTrue(A.is_ip("::1"))
        self.assertFalse(A.is_ip("example.com"))
        req = fake_request(headers={"host": "[::1]:8000"})
        self.assertEqual(A.request_host(req), "::1")
        self.assertEqual(A.request_host(fake_request(headers={"host": "[::1"})), "")  # malformed -> empty
        self.assertEqual(A.request_host(fake_request(headers={})), "")

    def test_public_paths_are_minimal(self):
        self.assertTrue(A.is_public_path("/"))
        self.assertTrue(A.is_public_path("/static/script.js"))
        self.assertTrue(A.is_public_path("/api/login"))
        for p in ("/api/state", "/api/set", "/static", "/staticfoo", "/api/login/x"):
            self.assertFalse(A.is_public_path(p), p)


class TestProtectionState(unittest.TestCase):
    def test_state_uses_cached_thresholds(self):
        p = mock.Mock(spec=A.PSU)
        readings = {
            "VSET1?": b"12.00", "ISET1?": b"1.000",
            "VOUT1?": b"11.90", "IOUT1?": b"0.500", "STATUS?": b"\x00",
        }
        p.io.side_effect = lambda command, _n=0: readings[command]
        p.idn = "Test PSU"
        with (
            mock.patch.dict(A.CFG, {
                "vmax": 30.0, "imax": 5.0, "read_only": False,
                "sample_ms": 250, "history_s": 300,
            }),
            mock.patch.dict(A.PROT, {"ovp": 20.0, "ocp": 4.0}),
            mock.patch.dict(A.DATA, {"state": None, "error": None}),
            mock.patch.object(A, "record"),
        ):
            result = A.state(p)

        self.assertEqual((result["ovp_value"], result["ocp_value"]), (20.0, 4.0))


class TestIndexHtml(Base):
    """Checks index.html: CSP compatibility, no external resources, IDs match script.js."""

    @classmethod
    def html(cls):
        f = ROOT / "index.html"
        if not f.exists():
            raise unittest.SkipTest("index.html not found")
        return f.read_text(encoding="utf-8")

    def test_no_inline_script_style_or_handlers(self):
        import re
        h = self.html()
        self.assertFalse(re.search(r"<script(?![^>]*\bsrc=)[^>]*>", h, re.IGNORECASE), "Inline <script>")
        self.assertNotIn("<style", h.lower())
        self.assertFalse(re.search(r"\son[a-z]+\s*=", h, re.IGNORECASE), "Inline event handler")
        self.assertFalse(re.search(r"\sstyle\s*=", h, re.IGNORECASE), "style= attribute (CSP)")
        self.assertNotIn("javascript:", h.lower())

    def test_only_same_origin_resources(self):
        import re
        h = self.html()
        for url in re.findall(r"(?:src|href|action)\s*=\s*[\"']([^\"']+)", h, re.IGNORECASE):
            if url.startswith(("#", "data:,")):
                continue
            self.assertTrue(url.startswith("/static/"), f"Unexpected/external URL: {url}")
        self.assertNotRegex(h, r"(?:src|href)=[\"']https?://")

    def test_assets_versioned_and_login_form_safe(self):
        h = self.html()
        self.assertEqual(h.count("__ASSET_VERSION__"), 2)  # CSS + JS
        self.assertIn('type="password"', h)
        self.assertIn('autocomplete="current-password"', h)
        self.assertIn('maxlength="64"', h)    # = server username limit
        self.assertIn('maxlength="1024"', h)  # = server password limit

    def test_all_script_ids_exist_in_html(self):
        import re
        js = ROOT / "static" / "script.js"
        if not js.exists():
            self.skipTest("script.js not found")
        ids = set(re.findall(r'\$\("([A-Za-z0-9_]+)"\)', js.read_text(encoding="utf-8")))
        have = set(re.findall(r'\bid="([^"]+)"', self.html()))
        self.assertFalse(ids - have, f"IDs in script.js without elements: {sorted(ids - have)}")

    def test_index_served_publicly_with_replaced_placeholder(self):
        f = ROOT / "index.html"
        if not f.exists():
            self.skipTest("index.html not found")
        with mock.patch.object(A, "INDEX_PATH", f):
            r = TestClient(A.app, base_url="http://localhost", client=("127.0.0.1", 1)).get("/")
        self.assertEqual(r.status_code, 200)  # accessible without login (login dialog)
        self.assertNotIn("__ASSET_VERSION__", r.text)
        self.assertIn("default-src 'none'", r.headers["content-security-policy"])


class TestFrontendStatic(unittest.TestCase):
    """Basic check that script.js does not use classic XSS sinks."""

    def test_script_js_has_no_dangerous_sinks(self):
        js = ROOT / "static" / "script.js"
        if not js.exists():
            self.skipTest("script.js not found")
        code = js.read_text(encoding="utf-8")
        for sink in ("eval(", "new Function", "document.write", "outerHTML",
                     "insertAdjacentHTML", "javascript:"):
            self.assertNotIn(sink, code, f"Dangerous sink: {sink}")
        # innerHTML is allowed only for clearing (= "")
        import re
        for m in re.finditer(r"innerHTML\s*=\s*([^;\n]+)", code):
            self.assertIn(m.group(1).strip(), ('""', "''"), "innerHTML with content")


if __name__ == "__main__":
    unittest.main(verbosity=2)
