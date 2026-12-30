#!/usr/bin/env python3
"""Generic security tests: routes and source files are discovered automatically.

Run: python -m unittest -v test_security_generic
Only the ADAPTER block knows this project. A new route or file is tested without
changes; a new PUBLIC route must be added there on purpose.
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
import ast
import json
import re
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

try:
    import fabs_lib_common  # noqa: F401
except ImportError:
    stub = types.ModuleType("fabs_lib_common")
    stub.log_event = lambda *a, **k: None
    sys.modules["fabs_lib_common"] = stub

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]

from argon2 import PasswordHasher
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

import app as A

ROOT = Path(A.__file__).resolve().parent

# ------------------------------------------------------------------ ADAPTER ---
PUBLIC = {("GET", "/"), ("GET", "/favicon.ico"), ("GET", "/api/auth"),
          ("POST", "/api/login")}
MOUNTS = {"/static"}
PASSWORD = "correct-horse-battery"
VMAX, IMAX = 12.0, 2.0  # below the hardware rating, so ignored limits show up
# Valid bodies let the fuzzer reach the code behind the input validation.
VALID = {
    "/api/set": [{"voltage": 1, "current": 1}],
    "/api/output": [{"on": True}],
    "/api/flags": [{"ovp": True}],
    "/api/protection": [{"ovp_value": 5, "ocp_value": 1}],
    "/api/settings": [{"sample_ms": 250}],
    "/api/slots": [{"action": "create", "name": "x"}, {"action": "save", "slot_id": "other"},
                   {"action": "switch", "slot_id": "other"},
                   {"action": "rename", "slot_id": "default", "name": "y"},
                   {"action": "delete", "slot_id": "default"}],
    "/api/record/start": [{"interval_ms": 1000}],
    "/api/login": [{"username": "fabs", "password": PASSWORD}],
}


class FakeSerial:
    """Stands in for the hardware and records every command."""
    log: list = []

    def __init__(self, *a, **k):
        self.last = ""

    def reset_input_buffer(self):
        pass

    def close(self):
        pass

    def write(self, data):
        self.last = data.decode("ascii")
        FakeSerial.log.append(self.last)

    def read(self, n):
        replies = {"*IDN?": b"FAKE PSU", "STATUS?": b"\x01", "VSET1?": b"05.00",
                   "ISET1?": b"0.500", "VOUT1?": b"05.00", "IOUT1?": b"0.100"}
        return replies.get(self.last, b"")


# ------------------------------------------------------------------- inputs ---
BAD_VALUES = [
    None, True, -1, 0, 2.5, 13, 31, 10**30, 1e308,
    float("nan"), float("inf"), "", " ", "a" * 2000, "../../secret.txt",
    "OUT1;VSET1:30", "OUT1\r\n", "<script>alert(1)</script>", "' OR 1=1 --",
    "$(id)", "%00", "\x00", "\ud800", "ä€𝔘", [], {}, [1], {"a": {"b": 1}},
]
RAW_BODIES = [b"", b"{", b"null", b"[]", b'"x"', b"\xff\xfe", b"NaN",
              b"[" * 8000 + b"]" * 8000, b'{"a":' * 2000 + b"1" + b"}" * 2000,
              b'{"voltage": 1' + b"0" * 5000 + b"}"]
TRAVERSAL = ["../secret.txt", "..%2fsecret.txt", "%2e%2e%2fsecret.txt",
             "..%252fsecret.txt", "..\\secret.txt", "....//secret.txt",
             "/etc/passwd", "secret.txt\x00.csv", "../auth.json", "../app.py"]
CANARY = "CANARY-7f3a9c"


def api_routes():
    for r in A.app.routes:
        if isinstance(r, APIRoute):
            for method in sorted(r.methods - {"HEAD", "OPTIONS"}):
                yield method, r


def fields_of(route):
    if route.body_field is None:
        return []
    model = route.body_field.field_info.annotation
    return list(getattr(model, "model_fields", {}))


def bodies(route):
    valid = VALID.get(route.path, [])
    yield from valid
    for base in valid or [{}]:
        for name in fields_of(route):
            for value in BAD_VALUES:
                yield {**base, name: value}
    yield {"unexpected_field": 1}


# -------------------------------------------------------------- live tests ---
class Live(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        (self.tmp / "secret.txt").write_text(CANARY)
        (self.tmp / "rec").mkdir()  # so that "rec/../x" resolves
        hasher = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
        cfg = dict(
            allow_any=False, nets=[A.ip_network("127.0.0.0/8")], hosts=set(),
            proxies=[], proxy_header="X-Forwarded-For", vmax=VMAX, imax=IMAX,
            read_only=False, sample_ms=250, history_s=300, session_s=3600,
            secure_cookie=False, serial="fake", baud=9600, gap=0.0)
        slots = {"default": {"name": "Default", "settings": {}},
                 "other": {"name": "Other", "settings": {"voltage": 3.0}}}
        auth = {"username": "fabs", "hash": hasher.hash(PASSWORD), "created": 1}
        patches = [
            mock.patch.dict(A.CFG, cfg, clear=True),
            mock.patch.dict(A.SESSIONS, clear=True),
            mock.patch.dict(A.PROT), mock.patch.dict(A.DATA), mock.patch.dict(A.REC),
            mock.patch.object(A, "Serial", FakeSerial),
            mock.patch.object(A, "make_hasher", return_value=hasher),
        ] + [mock.patch.object(A, k, v) for k, v in dict(
            _psu=None, AUTH=auth, AUTH_PATH=self.tmp / "auth.json",
            REC_DIR=self.tmp / "rec", SETTINGS_PATH=self.tmp / "config.json",
            THROTTLE=A.Throttle(10**9, 0, 0), ACTIVE_SLOT="default",
            SLOTS=slots, SAVED_SETTINGS={}).items()]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.stop_recording)
        FakeSerial.log = []
        self.client = self.make_client()

    def stop_recording(self):
        with A.REC_LOCK:
            A.rec_close()

    def make_client(self, ip="127.0.0.1"):
        return TestClient(A.app, base_url="http://localhost", client=(ip, 5000),
                          raise_server_exceptions=False)

    def send(self, method, path, body=None, raw=None, auth=True, headers=None,
             client=None):
        h = {"content-type": "application/json"}
        if auth:  # fresh session each time, since a request may end it
            h["cookie"] = f"{A.COOKIE}={A.new_session()[0]}"
        h.update(headers or {})
        if raw is None and method != "GET":
            raw = json.dumps({} if body is None else body).encode()
        c = client or self.make_client()
        return c.request(method, path, content=raw, headers=h)

    def all_requests(self):
        """(method, path, kwargs) for every route and every hostile input."""
        for method, r in api_routes():
            if method == "GET":
                names = [p.name for p in r.dependant.query_params]
                yield method, r.path, {}
                for n in names:
                    for v in ["", "x", "-1", "nan", "1e999", "a" * 2000] + TRAVERSAL:
                        yield method, str(self.client.build_request(
                            "GET", r.path, params={n: v}).url), {}
            else:
                for b in bodies(r):
                    yield method, r.path, {"body": b}
                for raw in RAW_BODIES:
                    yield method, r.path, {"raw": raw}


class TestAccessControl(Live):
    def test_routes_were_found(self):
        self.assertGreater(len(list(api_routes())), 5, "discovery broken")

    def test_only_listed_routes_are_public(self):
        for method, r in api_routes():
            if (method, r.path) in PUBLIC:
                continue
            with self.subTest(route=f"{method} {r.path}"):
                for body in VALID.get(r.path, [{}]):
                    res = self.send(method, r.path, body, auth=False)
                    self.assertEqual(res.status_code, 401)

    def test_no_unexpected_mounts_or_websockets(self):
        for r in A.app.routes:
            if not isinstance(r, APIRoute):
                self.assertIn(r.path, MOUNTS, "new non-HTTP-API route: check its auth")

    def test_anonymous_requests_have_no_side_effects(self):
        before = sorted(self.tmp.rglob("*"))
        for method, path, kw in self.all_requests():
            if (method, path.split("?")[0]) not in PUBLIC:
                self.send(method, path, auth=False, **kw)
        self.assertEqual(FakeSerial.log, [])
        self.assertEqual(sorted(self.tmp.rglob("*")), before)

    def test_foreign_ip_and_host_are_rejected_everywhere(self):
        outsider = self.make_client("203.0.113.5")
        for method, r in api_routes():
            with self.subTest(route=f"{method} {r.path}"):
                self.assertEqual(
                    self.send(method, r.path, client=outsider).status_code, 403)
                res = self.send(method, r.path, headers={"host": "evil.example"})
                self.assertEqual(res.status_code, 403)

    def test_cross_site_form_posts_are_rejected(self):
        types_ = ["text/plain", "application/x-www-form-urlencoded",
                  "multipart/form-data; boundary=x", ""]
        for method, r in api_routes():
            if method == "GET":
                continue
            for ctype in types_:
                with self.subTest(route=r.path, ctype=ctype):
                    res = self.send(method, r.path, VALID.get(r.path, [{}])[0],
                                    headers={"content-type": ctype})
                    self.assertGreaterEqual(res.status_code, 400)
        self.assertEqual(FakeSerial.log, [])

    def test_get_requests_change_nothing(self):
        for method, r in api_routes():
            if method == "GET":
                self.send(method, r.path)
        self.assertEqual([c for c in FakeSerial.log if "?" not in c], [])


class TestRobustness(Live):
    def test_hostile_input_never_crashes_or_leaks(self):
        failures = {}
        secrets_ = [CANARY, A.AUTH["hash"], A.SETUP_TOKEN, "Traceback (most",
                    "root:x:0:"]
        for auth in (True, False):
            for method, path, kw in self.all_requests():
                res = self.send(method, path, auth=auth, **kw)
                route = f"{method} {path.split('?')[0]}"
                # 502/503 are deliberate answers about the hardware
                if res.status_code >= 500 and res.status_code not in (502, 503):
                    failures.setdefault(f"{route} -> {res.status_code}", repr(kw)[:120])
                if any(s in res.text for s in secrets_):
                    failures.setdefault(f"{route} leaks a secret", repr(kw)[:120])
        self.assertFalse(failures, "\n" + "\n".join(
            f"{k}: {v}" for k, v in sorted(failures.items())))

    def test_static_files_cannot_be_escaped(self):
        for mount in MOUNTS:
            for payload in TRAVERSAL:
                for url in (f"{mount}/{payload}", f"{mount}/%2e%2e/{payload}"):
                    with self.subTest(url=url):
                        res = self.send("GET", url.replace("\x00", "%00"))
                        self.assertNotIn(CANARY, res.text)
                        self.assertNotIn("argon2", res.text)

    def test_security_headers_on_every_response(self):
        paths = [r.path for _, r in api_routes()] + ["/nope", "/static/nope"]
        for path in paths:
            for auth in (True, False):
                with self.subTest(path=path, auth=auth):
                    h = self.send("GET", path, auth=auth).headers
                    for name in ("content-security-policy", "x-frame-options",
                                 "x-content-type-options", "referrer-policy"):
                        self.assertIn(name, h)
                    self.assertNotIn("access-control-allow-origin", h)


class TestDeviceSafety(Live):
    """Invariants on what reaches the hardware, no matter which route sent it."""
    ALLOWED = re.compile(r"\*IDN\?|STATUS\?|[VI](SET|OUT)1\?|(VSET1|ISET1|OVP1|OCP1)"
                         r":\d{1,2}\.\d{2,3}|(OUT|OVP|OCP|BEEP)[01]")

    def fuzz_writes(self):
        for method, path, kw in self.all_requests():
            if method != "GET":
                self.send(method, path, **kw)

    def test_only_well_formed_commands_within_limits(self):
        self.fuzz_writes()
        self.assertTrue(any("VSET1:" in c for c in FakeSerial.log), "fuzzer too shallow")
        for cmd in set(FakeSerial.log):
            with self.subTest(cmd=cmd):
                self.assertRegex(cmd, rf"\A(?:{self.ALLOWED.pattern})\Z")
                for prefix, limit in (("VSET1:", VMAX), ("ISET1:", IMAX),
                                      ("OVP1:", A.HW_V), ("OCP1:", A.HW_I)):
                    if cmd.startswith(prefix):
                        self.assertLessEqual(float(cmd[len(prefix):]), limit)

    def test_read_only_never_writes_to_device(self):
        A.CFG["read_only"] = True
        self.fuzz_writes()
        self.assertEqual({c for c in FakeSerial.log if "?" not in c}, set())


# ------------------------------------------------------------ static checks ---
def sources(*suffixes):
    skip = {"venv", ".venv", "node_modules", "__pycache__", ".git", "tests"}
    files = []
    for f in ROOT.rglob("*"):
        rel = f.relative_to(ROOT)
        if (f.suffix in suffixes and not skip & set(rel.parts)
                and not f.name.startswith("test_") and ".min." not in f.name):
            files.append((rel, f))

    if files:
        result = subprocess.run(
            ["git", "check-ignore", "--no-index", "-z", "--stdin"],
            input=b"\0".join(rel.as_posix().encode() for rel, _ in files) + b"\0",
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=ROOT, check=False,
        )
        if result.returncode not in (0, 1):
            raise RuntimeError(f"git check-ignore failed: {result.stderr.decode().strip()}")
        ignored = {Path(path.decode()) for path in result.stdout.split(b"\0") if path}
    else:
        ignored = set()

    for rel, f in files:
        if rel not in ignored:
            yield rel, f.read_text(encoding="utf-8")


class TestPythonSource(unittest.TestCase):
    BANNED_CALLS = {"eval", "exec", "os.system", "os.popen", "pickle.load",
                    "pickle.loads", "marshal.loads", "yaml.load", "tempfile.mktemp",
                    "md5", "sha1", "hashlib.md5", "hashlib.sha1"}
    SECRET = re.compile(r"passw|secret|token|api_?key|hash|digest", re.I)

    def nodes(self, kind):
        found = list(sources(".py"))
        self.assertTrue(found, "no sources found")
        for name, code in found:
            for n in ast.walk(ast.parse(code)):
                if isinstance(n, kind):
                    yield f"{name}:{n.lineno}", n

    def test_no_dangerous_calls(self):
        for where, call in self.nodes(ast.Call):
            with self.subTest(where=where):
                self.assertNotIn(ast.unparse(call.func), self.BANNED_CALLS)
                for k in call.keywords:
                    value = getattr(k.value, "value", None)
                    self.assertFalse(k.arg in ("shell", "debug", "reload") and value is True,
                                     f"{k.arg}=True")
                    self.assertFalse(k.arg == "verify" and value is False, "verify=False")

    def test_no_insecure_random(self):
        for where, n in self.nodes((ast.Import, ast.ImportFrom)):
            names = [n.module] if isinstance(n, ast.ImportFrom) else [a.name for a in n.names]
            self.assertNotIn("random", names, f"{where}: use 'secrets'")

    def test_no_hardcoded_secrets(self):
        for where, n in self.nodes(ast.Assign):
            text = getattr(n.value, "value", None)
            for t in n.targets:
                if isinstance(t, ast.Name) and self.SECRET.search(t.id):
                    self.assertFalse(isinstance(text, str) and len(text) >= 6, where)

    def test_secrets_are_not_compared_with_equals(self):
        for where, n in self.nodes(ast.Compare):
            if isinstance(n.ops[0], (ast.Eq, ast.NotEq)):
                parts = [n.left, *n.comparators]
                # constants and type/len/set checks do not compare secret values
                if any(isinstance(p, (ast.Constant, ast.Set)) or (
                        isinstance(p, ast.Call)
                        and ast.unparse(p.func) in ("set", "len", "type")) for p in parts):
                    continue
                self.assertFalse(any(self.SECRET.search(ast.unparse(p)) for p in parts),
                                 f"{where}: use compare_digest")

    def test_secrets_are_not_logged(self):
        for where, call in self.nodes(ast.Call):
            if re.search(r"(^|\.)(log\w*|print|debug|info|warning|error)$",
                         ast.unparse(call.func)):
                for n in ast.walk(call):
                    if isinstance(n, ast.Name) and re.search(
                            r"^(password|pw|token|cookie)$", n.id, re.I):
                        self.fail(f"{where}: logs '{n.id}'")


class TestFrontendSource(unittest.TestCase):
    def check(self, suffixes, patterns):
        found = list(sources(*suffixes))
        self.assertTrue(found, f"no {suffixes} files found under {ROOT}")
        for name, code in found:
            for label, pattern in patterns.items():
                with self.subTest(file=str(name), rule=label):
                    self.assertNotRegex(code, pattern)

    def test_javascript(self):
        self.check([".js"], {
            "eval": r"\beval\s*\(|new\s+Function\b",
            "HTML sink": r"\.(inner|outer)HTML\s*\+?=(?!\s*([\"']{2})\s*;)"
                         r"|insertAdjacentHTML|document\.write",
            "string timer": r"set(Timeout|Interval)\s*\(\s*[\"'`]",
            "secret in storage": r"(?i)(local|session)Storage\.setItem\([^)]*(pass|token)",
            "external URL": r"(fetch|import)\s*\(\s*[\"'`](https?:)?//",
        })

    def test_html(self):
        self.check([".html"], {
            "inline script": r"(?i)<script(?![^>]*\bsrc=)",
            "inline handler": r"(?i)<[^>]*\son[a-z]+\s*=",
            "javascript: URL": r"(?i)javascript:",
            "external resource": r"(?i)<(script|link|img|iframe|form)\b[^>]*"
                                 r"(src|href|action)\s*=\s*[\"'](https?:)?//",
        })

    def test_css(self):
        self.check([".css"], {
            "external resource": r"(?i)(url\(|@import)\s*[\"']?(https?:)?//"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
