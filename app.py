#!/usr/bin/env python3
"""Web interface for controlling a Korad KA3005P power supply.

The device uses serial commands without a line ending. This entrypoint
starts a small FastAPI server for local network control and monitoring.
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
from __future__ import annotations

from argparse import ArgumentParser
from collections import deque
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from hashlib import sha256
from hmac import compare_digest
from ipaddress import ip_address, ip_network
from json import JSONDecodeError, dumps, loads
from math import ceil, isfinite
from os import O_CREAT, O_TRUNC, O_WRONLY, chmod, cpu_count, fdopen, fsync
from os import open as os_open
from pathlib import Path
from re import compile as regex_compile
from secrets import token_urlsafe
from threading import Event, Lock, RLock, Thread
from time import gmtime, monotonic, perf_counter, sleep, strftime, time
from unicodedata import normalize
from urllib.parse import urlsplit
from uuid import uuid4

from argon2 import PasswordHasher, extract_parameters
from argon2.exceptions import InvalidHashError, VerificationError
from colorama import init
from fabs_lib_common import log_event
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from serial import Serial, SerialException
from serial.tools import list_ports
from uvicorn import run as uvicorn_run

HW_V = 30.0
HW_I = 5.0
CFG: dict = {}
SETTINGS_PATH = Path(__file__).with_name("config.json")
SAVED_SETTINGS: dict = {}
SETTINGS_LOCK = Lock()
# Held across multi-command supply operations and the matching settings update,
# so that "output on" or another change cannot slip in between the commands.
WRITE_LOCK = RLock()
ACTIVE_SLOT = "default"
SLOTS: dict = {"default": {"name": "Default", "settings": {}}}
HARDWARE_SETTINGS = {
    "voltage",
    "current",
    "ovp_value",
    "ocp_value",
    "ovp",
    "ocp",
    "beep",
}
CONFIG_MISSING = object()
# OVP/OCP thresholds cannot be queried over this serial command protocol.
PROT: dict = {"ovp": None, "ocp": None}
# The sampler thread polls quickly; browsers only read this cached state.
HIST: deque = deque()  # (unix time, volts, amps), pruned to --history-seconds
DATA: dict = {
    "state": None,
    "error": "Connecting to the power supply...",
    "actual_ms": None,
}
DATA_LOCK = Lock()
STOP = Event()

# --- Login (single account, created by the very first login) ---
AUTH_PATH = Path(__file__).with_name("auth.json")
AUTH: dict | None = None  # {"username": str, "hash": str, "created": float}
AUTH_LOCK = Lock()  # also serialises all Argon2 work (one hash at a time)
AUTH_TARGET_S = 0.5  # wanted duration of one Argon2id hash on this machine
ARGON_MEMORY_KIB = 64 * 1024
ARGON_MAX_TIME_COST = 20
COOKIE = "ka_session"
SESSIONS: dict[str, float] = {}  # sha256(token) -> expiry (unix time)
SESSIONS_LOCK = Lock()
PUBLIC_API = {"/api/auth", "/api/login"}
# Needed to create the account; printed to the server log while none exists.
SETUP_TOKEN = token_urlsafe(16)
# The login page itself needs the page and its assets before anyone is logged in.
PUBLIC_PREFIXES = ("/static/",)
INDEX_PATH = Path(__file__).with_name("index.html")
STATIC_DIR = Path(__file__).with_name("static")
# Everything is served from this origin: no inline script or style, no third parties.
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; object-src 'none'; script-src 'self'; style-src 'self'; "
        "font-src 'self'; img-src 'self' data:; connect-src 'self'; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none';"
        "manifest-src 'self';"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}

# --- Recording to CSV (runs on the server, independent of any browser) ---
REC_DIR = Path(__file__).with_name("recordings")
REC_LOCK = Lock()  # guards REC and every write to the open file
REC_MAX_BYTES = 50 * 1024 * 1024  # a recording stops by itself at this size
REC_MIN_MS, REC_MAX_MS = 100, 3_600_000
REC_NAME = regex_compile(r"recording_[0-9]{8}_[0-9]{6}(?:_[0-9]+)?\.csv")
REC: dict = {
    "active": False,
    "fh": None,
    "name": None,
    "start": 0.0,
    "end": None,
    "interval_ms": None,
    "voltage": True,
    "current": True,
    "rows": 0,
    "bytes": 0,
    "next_due": 0.0,
    "error": None,
}
MAX_BODY_BYTES = 16 * 1024  # every request body is tiny JSON; refuse anything bigger
PASSWORD_MIN = 12  # characters, enforced when the account is created
FAIL_FREE = 5  # failed attempts per client IP before the lockout starts
FAIL_BASE_S = 30
FAIL_CAP_S = 900


def has_surrogate(text: str) -> bool:
    """Lone surrogates are valid in JSON escapes but cannot be encoded as UTF-8."""
    return any("\ud800" <= c <= "\udfff" for c in text)


def validate_settings(settings: object, source: Path, vmax: float, imax: float) -> dict:
    if not isinstance(settings, dict):
        raise ValueError(f"Settings in {source} must be a JSON object")

    allowed = HARDWARE_SETTINGS | {"sample_ms"}
    unknown = settings.keys() - allowed
    if unknown:
        raise ValueError(f"Unknown settings in {source}: {', '.join(sorted(unknown))}")
    # Older versions stored a protection threshold under the on/off key.
    for key in ("ovp", "ocp"):
        value = settings.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            settings[f"{key}_value"] = value
            settings[key] = True  # the previous on/off state is lost: protect
            log_event(
                f"Repaired {key} in {source}: threshold {value:g}, protection on",
                level="WARNING",
            )
    for key, hi, unit, decimals in (
        ("voltage", vmax, "V", 2),
        ("current", imax, "A", 3),
        ("ovp_value", HW_V, "V", 2),
        ("ocp_value", HW_I, "A", 3),
    ):
        if key in settings:
            value = settings[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{key} in {source} must be a number")
            value = round(value, decimals)
            # Range first: isfinite() overflows on huge integers.
            if not 0 <= value <= hi:
                raise ValueError(
                    f"{key} in {source} must be between 0 and {hi:g} {unit}"
                )
            settings[key] = value
    for key in ("ovp", "ocp", "beep"):
        if key in settings and not isinstance(settings[key], bool):
            raise ValueError(f"{key} in {source} must be true or false")
    if "sample_ms" in settings:
        value = settings["sample_ms"]
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not 100 <= value <= 5000
        ):
            raise ValueError(
                f"sample_ms in {source} must be an integer between 100 and 5000"
            )
    return settings


def read_config(path: Path) -> object:
    try:
        return loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return CONFIG_MISSING
    except (OSError, UnicodeDecodeError, JSONDecodeError) as e:
        raise ValueError(f"Cannot read settings file {path}: {e}") from e


def load_settings(path: Path, vmax: float, imax: float) -> dict:
    """Load and validate a legacy single-slot settings file."""
    data = read_config(path)
    if data is CONFIG_MISSING:
        return {}
    return validate_settings(data, path, vmax, imax)


def load_slots(path: Path, vmax: float, imax: float) -> tuple[str, dict]:
    """Load named profiles, migrating the original flat settings format."""
    data = read_config(path)
    if data is CONFIG_MISSING:
        return "default", {"default": {"name": "Default", "settings": {}}}
    if not isinstance(data, dict) or not {"active_slot", "slots"}.issubset(data):
        settings = validate_settings(data, path, vmax, imax)
        return "default", {"default": {"name": "Default", "settings": settings}}
    if set(data) != {"active_slot", "slots"}:
        raise ValueError(f"Unknown fields in settings file {path}")

    active = data["active_slot"]
    slots = data["slots"]
    if not isinstance(slots, dict) or not slots:
        raise ValueError(f"slots in {path} must be a non-empty object")
    if not isinstance(active, str) or active not in slots:
        raise ValueError(f"active_slot in {path} must refer to a saved slot")

    validated = {}
    names = set()
    for slot_id, slot in slots.items():
        if not isinstance(slot_id, str) or not slot_id or not isinstance(slot, dict):
            raise ValueError(f"Invalid slot entry in {path}")
        if set(slot) != {"name", "settings"}:
            raise ValueError(f"Invalid slot fields in {path}")
        name, settings = slot.get("name"), slot.get("settings")
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 40:
            raise ValueError(f"Slot names in {path} must be 1 to 40 characters")
        if has_surrogate(name):
            raise ValueError(f"Slot names in {path} contain invalid characters")
        if name.strip().casefold() in names:
            raise ValueError(f"Slot names in {path} must be unique")
        names.add(name.strip().casefold())
        validated[slot_id] = {
            "name": name.strip(),
            "settings": validate_settings(settings, path, vmax, imax),
        }
    return active, validated


def write_slots(active: str, slots: dict) -> None:
    temporary = SETTINGS_PATH.with_name(SETTINGS_PATH.name + ".tmp")
    document = {"active_slot": active, "slots": slots}
    try:
        with open(temporary, "w", encoding="utf-8") as f:
            f.write(dumps(document, indent=2) + "\n")
            f.flush()
            fsync(f.fileno())  # a power cut must not leave an empty file behind
        temporary.replace(SETTINGS_PATH)
    except OSError as e:
        raise HTTPException(
            500, f"Could not save settings to {SETTINGS_PATH}: {e}"
        ) from e


def save_slots(active: str, slots: dict) -> None:
    global ACTIVE_SLOT, SAVED_SETTINGS, SLOTS
    with SETTINGS_LOCK:
        write_slots(active, slots)
        ACTIVE_SLOT = active
        SLOTS = slots
        SAVED_SETTINGS = dict(slots[active]["settings"])


def apply_settings(p: PSU, settings: dict) -> None:
    """Apply saved profile values without changing the output state."""
    has_hardware_settings = bool(HARDWARE_SETTINGS.intersection(settings))
    if not has_hardware_settings:
        return

    # Protection that gets switched off goes first, switched on goes last.
    for key in ("ovp", "ocp"):
        if key in settings and not settings[key]:
            p.io(f"{key.upper()}0")
    # Avoid a false trip between the two writes: when the setpoint rises, the new
    # threshold goes first; otherwise the setpoint goes first. This needs only the
    # setpoint, which can be read back (the old threshold cannot).
    for setpoint, command, fmt, threshold, t_command in (
        ("voltage", "VSET1", ".2f", "ovp_value", "OVP1:"),
        ("current", "ISET1", ".3f", "ocp_value", "OCP1:"),
    ):
        writes = []
        if setpoint in settings:
            writes.append(f"{command}:{settings[setpoint]:{fmt}}")
        if threshold in settings:
            writes.append(f"{t_command}{settings[threshold]:{fmt}}")
        if len(writes) == 2 and settings[setpoint] > num(p.io(f"{command}?", 5)):
            writes.reverse()
        for write in writes:
            p.io(write)
    for key in ("ovp", "ocp"):
        if settings.get(key):
            p.io(f"{key.upper()}1")
    if "beep" in settings:
        p.io(f"BEEP{int(settings['beep'])}")
    for key in ("ovp_value", "ocp_value"):
        if key in settings:
            PROT["ovp" if key == "ovp_value" else "ocp"] = settings[key]


def matches_supply(p: PSU, settings: dict) -> bool:
    """True if every readable value of the profile is what the supply has now.

    The OVP/OCP thresholds cannot be read back, so they are not compared. A
    profile without any readable value cannot be verified and does not match.
    """
    keys = [k for k in ("voltage", "current", "ovp", "ocp", "beep") if k in settings]
    if not keys:
        return False
    vset, iset = num(p.io("VSET1?", 5)), num(p.io("ISET1?", 5))
    raw = p.io("STATUS?", 1)
    if len(raw) != 1:
        raise Bad("No status response")
    actual = {
        "voltage": round(vset, 2),
        "current": round(iset, 3),
        "ocp": bool(raw[0] & 32),
        "ovp": bool(raw[0] & 128),
        "beep": bool(raw[0] & 16),
    }
    return all(settings[k] == actual[k] for k in keys)


def restore_settings(p: PSU) -> None:
    """On (re)connect, load the active profile only if the supply already matches it.

    Then only the thresholds are left to write. Otherwise nothing is written and
    the thresholds count as unknown.
    """
    with WRITE_LOCK:
        with SETTINGS_LOCK:
            settings = dict(SAVED_SETTINGS)
        PROT.update(ovp=None, ocp=None)
        if not matches_supply(p, settings):
            return
        thresholds = {
            k: settings[k] for k in ("ovp_value", "ocp_value") if k in settings
        }
        if CFG["read_only"]:
            PROT.update(
                ovp=thresholds.get("ovp_value"), ocp=thresholds.get("ocp_value")
            )
        else:
            apply_settings(p, thresholds)


class Bad(Exception):
    """Unexpected response from the power supply."""


class PSU:
    """Serial connection; the device expects commands without a line ending."""

    def __init__(self, dev: str, baud: int, gap: float):
        self.gap, self.last, self.lock = gap, 0.0, Lock()
        self.ser = Serial(dev, baud, timeout=0.5, write_timeout=1)
        self.idn = self.io("*IDN?", 64).decode("ascii", "replace").strip("\x00\r\n ")

    def io(self, cmd: str, n: int = 0) -> bytes:
        with self.lock:
            wait = self.last + self.gap - monotonic()
            if wait > 0:
                sleep(wait)  # Some firmware misses commands without a short pause.
            self.ser.reset_input_buffer()
            self.ser.write(cmd.encode("ascii"))
            data = self.ser.read(n) if n else b""
            self.last = monotonic()
            return data

_psu = None
_psu_lock = Lock()


def find_port() -> str | None:
    ports = list_ports.comports()
    for p in ports:
        if (p.vid, p.pid) == (0x0416, 0x5011):
            return p.device
    return ports[0].device if len(ports) == 1 else None


def psu() -> PSU:
    global _psu
    with _psu_lock:
        if _psu is None:
            dev = CFG["serial"] or find_port()
            if not dev:
                raise HTTPException(
                    503,
                    "Power supply not found (check USB or specify --serial)",
                )
            try:
                _psu = PSU(dev, CFG["baud"], CFG["gap"])
            except (SerialException, OSError) as e:
                raise HTTPException(503, f"Serial port unavailable: {e}")
        return _psu


def drop(p: PSU | None = None):
    """Close the connection; with p given, only if it is still the current one."""
    global _psu
    with _psu_lock:
        if _psu is None or (p is not None and _psu is not p):
            return
        try:
            _psu.ser.close()
        except (SerialException, OSError) as e:
            log_event(f"Error closing serial port: {e}", level="WARNING")
        _psu = None


def run(fn):
    p = psu()
    try:
        return fn(p)
    except (SerialException, OSError) as e:
        drop(p)
        raise HTTPException(503, f"Connection lost: {e}")
    except Bad as e:
        drop(p)
        raise HTTPException(502, str(e))


def num(b: bytes) -> float:
    try:
        return float(b.decode("ascii").strip("\x00\r\n "))
    except ValueError:
        raise Bad(f"Unexpected response: {b!r}")


def state(p: PSU) -> dict:
    vset, iset = num(p.io("VSET1?", 5)), num(p.io("ISET1?", 5))
    vout, iout = num(p.io("VOUT1?", 5)), num(p.io("IOUT1?", 5))
    raw = p.io("STATUS?", 1)
    if len(raw) != 1:
        raise Bad("No status response")
    s = raw[0]  # Status bits: 0 CV/CC, 4 Beep, 5 OCP, 6 Output, 7 OVP
    result = {
        "idn": p.idn,
        "vset": vset,
        "iset": iset,
        "vout": vout,
        "iout": iout,
        "power": round(vout * iout, 3),
        "output": bool(s & 64),
        "mode": "CV" if s & 1 else "CC",
        "ocp": bool(s & 32),
        "ovp": bool(s & 128),
        "beep": bool(s & 16),
        "raw": s,
        "ovp_value": PROT["ovp"],
        "ocp_value": PROT["ocp"],
        "limits": {
            "vmax": CFG["vmax"],
            "imax": CFG["imax"],
            "hw_v": HW_V,
            "hw_i": HW_I,
        },
        "read_only": CFG["read_only"],
        "sample_ms": CFG["sample_ms"],
        "history_s": CFG["history_s"],
    }
    with DATA_LOCK:
        DATA["state"], DATA["error"] = dict(result), None
    record(vout, iout)
    return result


def is_ip(h: str) -> bool:
    try:
        ip_address(h)
        return True
    except ValueError:
        return False


def record(v: float, i: float) -> None:
    """Append one sample to the history and track the real sampling interval."""
    now = round(time(), 3)
    with DATA_LOCK:
        if HIST:
            dt = min((now - HIST[-1][0]) * 1000, 5000)
            old = DATA["actual_ms"]
            DATA["actual_ms"] = dt if old is None else 0.8 * old + 0.2 * dt
        HIST.append((now, v, i))
        cutoff = now - CFG["history_s"]
        while HIST and HIST[0][0] < cutoff:
            HIST.popleft()
    rec_offer(now, v, i)


def rec_status() -> dict:
    with REC_LOCK:
        end = time() if REC["active"] else REC["end"]
        return {
            "active": REC["active"],
            "name": REC["name"],
            "interval_ms": REC["interval_ms"],
            "voltage": REC["voltage"],
            "current": REC["current"],
            "rows": REC["rows"],
            "bytes": REC["bytes"],
            "elapsed_s": round(end - REC["start"], 1) if end and REC["start"] else 0.0,
            "error": REC["error"],
            "max_bytes": REC_MAX_BYTES,
        }


def rec_close(error: str | None = None) -> None:
    """Finish the recording. The caller holds REC_LOCK."""
    fh, REC["fh"] = REC["fh"], None
    REC["active"], REC["end"] = False, time()
    if error:
        REC["error"] = error
    if fh:
        try:
            fh.close()
        except OSError:
            pass


def rec_offer(t: float, v: float, i: float) -> None:
    """Called for every sample; writes a row when the record interval has elapsed."""
    with REC_LOCK:
        if not REC["active"] or t < REC["next_due"]:
            return
        interval = REC["interval_ms"] / 1000
        REC["next_due"] += (int((t - REC["next_due"]) / interval) + 1) * interval
        stamp = datetime.fromtimestamp(t, UTC).isoformat(
            timespec="milliseconds"
        )
        cols = [stamp.replace("+00:00", "Z"), f"{t - REC['start']:.3f}"]
        if REC["voltage"]:
            cols.append(f"{v:.2f}")
        if REC["current"]:
            cols.append(f"{i:.3f}")
        line = ",".join(cols) + "\n"
        try:
            REC["fh"].write(line)
            REC["fh"].flush()
        except OSError as e:
            rec_close(f"Recording stopped, write error: {e}")
            return
        REC["rows"] += 1
        REC["bytes"] += len(line)
        if REC["bytes"] >= REC_MAX_BYTES:
            rec_close("Recording stopped: file size limit reached")


def sample_period_ms() -> int:
    """Return the chosen sample interval, faster during recording."""
    with REC_LOCK:
        if REC["active"]:
            return min(CFG["sample_ms"], REC["interval_ms"])
    return CFG["sample_ms"]


def fast_sample(p: PSU) -> None:
    """Read only voltage and current (2 commands) and update the cached state."""
    v, i = num(p.io("VOUT1?", 5)), num(p.io("IOUT1?", 5))
    with DATA_LOCK:
        st = DATA["state"]
        if st is not None:
            DATA["state"] = {
                **st,
                "vout": v,
                "iout": i,
                "power": round(v * i, 3),
            }
        DATA["error"] = None
    record(v, i)


def sampler() -> None:
    """Background loop: fast V/I samples, full status refresh every --status-ms."""
    last_full = 0.0
    ok = None
    configured: PSU | None = None
    while not STOP.is_set():
        t0 = monotonic()
        p = None
        try:
            p = psu()
            if configured is not p:
                # Confirm the supply is responding before sending profile writes.
                state(p)
                restore_settings(p)
                state(p)
                last_full = t0
                configured = p
            elif t0 - last_full >= CFG["status_s"]:
                state(p)
                last_full = t0
            else:
                fast_sample(p)
            if ok is not True:
                log_event("Power supply sampling active", level="INFO")
            ok = True
        except Exception as e:  # noqa: BLE001 - keep sampler alive after unexpected errors
            msg = e.detail if isinstance(e, HTTPException) else str(e)
            if isinstance(e, (SerialException, OSError, Bad)):
                drop(p)
            with DATA_LOCK:
                DATA["error"] = msg
            if ok is not False:
                log_event(f"Sampler: {msg}", level="WARNING")
            ok, last_full = False, 0.0
            STOP.wait(CFG["retry_s"])
            continue
        STOP.wait(max(0.0, sample_period_ms() / 1000 - (monotonic() - t0)))


@asynccontextmanager
async def lifespan(_app):
    worker = Thread(target=sampler, name="sampler", daemon=True)
    worker.start()
    yield
    STOP.set()
    worker.join(timeout=2)
    with REC_LOCK:
        if REC["active"]:
            rec_close()


app = FastAPI(
    title="KA3005P Remote",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


@app.exception_handler(RequestValidationError)
def invalid_request(_request: Request, _exc: RequestValidationError):
    """Do not echo the input: NaN or lone surrogates cannot be encoded again."""
    return JSONResponse({"detail": "Invalid request"}, status_code=422)


def request_host(request: Request) -> str:
    """Hostname from the Host header; empty if it is missing or malformed."""
    try:
        return urlsplit("//" + request.headers.get("host", "")).hostname or ""
    except ValueError:
        return ""


def is_public_path(path: str) -> bool:
    return (
        path in {"/", "/favicon.ico"}
        or path in PUBLIC_API
        or path.startswith(PUBLIC_PREFIXES)
    )


@app.middleware("http")
async def guard(request: Request, call_next):
    response = await check_request(request, call_next)
    response.headers.update(SECURITY_HEADERS)
    path = request.url.path
    if path.startswith("/static/"):
        if response.status_code != 200:
            response.headers["Cache-Control"] = "no-store"
        elif "v" in request.query_params:
            # The page asks for ?v=<hash of the files>, so a change gets a new URL.
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        elif path.startswith("/static/fonts/"):
            response.headers["Cache-Control"] = "public, max-age=2592000"
        else:
            response.headers["Cache-Control"] = "no-cache"  # revalidate every time
    else:
        response.headers.setdefault("Cache-Control", "no-store")
    return response


async def check_request(request: Request, call_next):
    def deny(msg, status=403):
        return JSONResponse({"detail": msg}, status_code=status)

    if not CFG["allow_any"]:
        try:
            ip = ip_address(client_ip(request))
        except ValueError:
            return deny("Access denied")
        if not any(ip in n for n in CFG["nets"]):
            return deny("IP address not allowed")
        # DNS-rebinding protection: allow IP literals, localhost, or --allow-host
        host = request_host(request)
        if not (is_ip(host) or host == "localhost" or host in CFG["hosts"]):
            return deny("Host header not allowed")
    # Bound the body size before anything parses it (all bodies are small JSON).
    # Chunked framing overrides Content-Length, so it must be refused outright.
    if "transfer-encoding" in request.headers:
        return deny("Transfer-Encoding not supported", 411)
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        length = request.headers.get("content-length", "")
        if not length.isascii() or not length.isdigit():
            return deny("Content-Length required", 411)
        if int(length) > MAX_BODY_BYTES:
            return deny("Request body too large", 413)
    # Require JSON for POST requests so cross-site forms cannot use simple requests.
    if request.method == "POST" and not request.headers.get(
        "content-type", ""
    ).startswith("application/json"):
        return deny("JSON required")
    # Deny by default: only the page, its assets and the login calls are public.
    if (
        not CFG.get("no_login", False)
        and not is_public_path(request.url.path)
        and not session_valid(request)
    ):
        return JSONResponse({"detail": "Login required"}, status_code=401)
    return await call_next(request)


def writable():
    if CFG["read_only"]:
        raise HTTPException(403, "Read-only mode is active (--read-only)")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SetBody(Strict):
    voltage: float | None = None
    current: float | None = None


class OutBody(Strict):
    on: bool


class FlagBody(Strict):
    ovp: bool | None = None
    ocp: bool | None = None
    beep: bool | None = None


class ProtBody(Strict):
    ovp_value: float | None = None
    ocp_value: float | None = None


def checked(name: str, v: float, hi: float, unit: str, nd: int) -> float:
    v = round(v, nd) if isfinite(v) else v
    if not isfinite(v) or not 0 <= v <= hi:
        raise HTTPException(422, f"{name}: allowed range is 0 to {hi:g} {unit}")
    return v


# ---------------------------------------------------------------- login ---


class Throttle:
    """Per-client lockout with exponential backoff.

    Every attempt is counted when it starts and cleared on success, so a flood of
    parallel guesses is cut off before it can burn CPU on Argon2.
    """

    def __init__(self, free: int, base: float, cap: float):
        self.free, self.base, self.cap = free, base, cap
        self.entries: dict[
            str, list[float]
        ] = {}  # key -> [attempts, locked_until, last_seen]
        self.lock = Lock()

    def attempt(self, key: str) -> float:
        """Return the rejection wait, or register the attempt."""
        now = monotonic()
        with self.lock:
            for k in [
                k for k, e in self.entries.items() if now - e[2] > 3600 and now >= e[1]
            ]:
                del self.entries[k]
            e = self.entries.setdefault(key, [0, 0.0, now])
            e[2] = now
            if now < e[1]:
                return e[1] - now
            e[0] += 1
            if e[0] >= self.free:
                e[1] = now + min(self.cap, self.base * 2 ** (e[0] - self.free))
            return 0.0

    def reset(self, key: str) -> None:
        with self.lock:
            self.entries.pop(key, None)


THROTTLE = Throttle(FAIL_FREE, FAIL_BASE_S, FAIL_CAP_S)
VERIFIER = PasswordHasher()  # verifies with the parameters stored inside each hash


def parse_ip(value: str):
    """Parse an address (IPv4-mapped IPv6 becomes IPv4); None if it is not one."""
    try:
        ip = ip_address(value.strip())
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip


def client_ip(request: Request) -> str:
    """Address of the real client.

    Only when the TCP peer is a trusted proxy (--trusted-proxy) is the address
    taken from the proxy header (--proxy-header). The header is read from the
    right, skipping trusted proxies, so entries a client put in front of it are
    never believed. A direct connection can never set its own address.
    """
    host = request.client.host if request.client else "?"
    peer = parse_ip(host)
    if peer is None:
        return host
    proxies = CFG.get("proxies") or []
    if proxies and any(peer in n for n in proxies):
        header = request.headers.get(CFG["proxy_header"], "")
        for entry in reversed([x for x in header.split(",") if x.strip()]):
            hop = parse_ip(entry)
            if hop is None:
                return "?"  # malformed header from the proxy: fail closed
            if not any(hop in n for n in proxies):
                return str(hop)
        # every hop is a trusted proxy: the leftmost is the origin
        if header.strip():
            return str(parse_ip(header.split(",")[0]) or peer)
    return str(peer)


def is_local_request(request: Request) -> bool:
    """Return true if the request appears to come from this machine.

    This is not proof: a reverse proxy on the same machine can make remote
    clients look exactly like this (nginx does so by default). Account creation
    therefore also requires SETUP_TOKEN.
    """
    if client_ip(request) not in {"127.0.0.1", "::1"}:
        return False
    return request_host(request) in {"localhost", "127.0.0.1", "::1"}


def load_auth(path: Path) -> dict | None:
    try:
        data = loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError, JSONDecodeError) as e:
        raise ValueError(f"Cannot read account file {path}: {e}") from e
    if (
        not isinstance(data, dict)
        or set(data) != {"username", "hash", "created"}
        or not isinstance(data["username"], str)
        or not isinstance(data["hash"], str)
    ):
        raise ValueError(f"Invalid account file {path}")
    try:
        extract_parameters(data["hash"])
    except InvalidHashError as e:
        raise ValueError(f"Invalid password hash in {path}") from e
    return data


def write_auth(doc: dict) -> None:
    temporary = AUTH_PATH.with_name(AUTH_PATH.name + ".tmp")
    try:
        fd = os_open(temporary, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
        with fdopen(fd, "w", encoding="utf-8") as f:
            f.write(dumps(doc, indent=2) + "\n")
            f.flush()
            fsync(f.fileno())
        try:
            chmod(temporary, 0o600)
        except OSError:
            pass
        temporary.replace(AUTH_PATH)
    except OSError as e:
        raise HTTPException(
            500, f"Could not save the account to {AUTH_PATH}: {e}"
        ) from e


def make_hasher() -> PasswordHasher:
    """Pick the Argon2id time cost so that one hash takes about AUTH_TARGET_S here."""
    lanes = max(1, min(4, cpu_count() or 1))

    def timed(time_cost: int) -> tuple[PasswordHasher, float]:
        ph = PasswordHasher(
            time_cost=time_cost,
            memory_cost=ARGON_MEMORY_KIB,
            parallelism=lanes,
        )
        t0 = perf_counter()
        ph.hash("calibration")
        return ph, perf_counter() - t0

    timed(1)  # warm-up: the first run pays for page faults and is not representative
    cost = 1
    for _ in range(3):  # a few corrections converge on the target
        ph, took = timed(cost)
        better = max(1, min(ARGON_MAX_TIME_COST, round(cost * AUTH_TARGET_S / took)))
        if better == cost:
            break
        cost = better
    else:
        ph, took = timed(cost)
    log_event(
        f"Argon2id: time_cost={cost}, memory={ARGON_MEMORY_KIB // 1024} MiB, "
        f"parallelism={lanes}, {took * 1000:.0f} ms per hash",
        level="INFO",
    )
    return ph


def clean_username(value: str) -> str:
    name = normalize("NFKC", value.strip())
    if not 1 <= len(name) <= 64:
        raise HTTPException(422, "Username must be 1 to 64 characters")
    return name


def clean_password(value: str) -> str:
    pw = normalize("NFKC", value)
    if not 1 <= len(pw) <= 1024:
        raise HTTPException(422, "Password must be 1 to 1024 characters")
    return pw


def same_name(a: str, b: str) -> bool:
    return compare_digest(a.casefold().encode(), b.casefold().encode())


def new_session() -> tuple[str, int]:
    token = token_urlsafe(32)
    ttl = CFG["session_s"]
    now = time()
    with SESSIONS_LOCK:
        for k in [k for k, exp in SESSIONS.items() if exp <= now]:
            del SESSIONS[k]
        SESSIONS[sha256(token.encode()).hexdigest()] = now + ttl
    return token, ttl


def session_valid(request: Request) -> bool:
    token = request.cookies.get(COOKIE)
    if not token:
        return False
    key = sha256(token.encode()).hexdigest()
    with SESSIONS_LOCK:
        exp = SESSIONS.get(key)
        if exp is None:
            return False
        if exp <= time():
            del SESSIONS[key]
            return False
        return True


def drop_session(request: Request) -> None:
    token = request.cookies.get(COOKIE)
    if token:
        with SESSIONS_LOCK:
            SESSIONS.pop(sha256(token.encode()).hexdigest(), None)


class LoginBody(Strict):
    username: str = Field(max_length=256)
    password: str = Field(max_length=4096)
    setup_token: str = Field(default="", max_length=128)


class Empty(Strict):
    pass


@app.get("/favicon.ico", include_in_schema=False)
async def favicon() -> FileResponse:
    return FileResponse(
        STATIC_DIR / "icons" / "favicon.ico",
        media_type="image/x-icon",
    )


@app.get("/api/auth")
def auth_status(request: Request):
    if CFG.get("no_login", False):
        return {"authenticated": True, "setup": False, "can_setup": False}
    return {
        "authenticated": session_valid(request),
        "setup": AUTH is None,
        "can_setup": AUTH is None and is_local_request(request),
    }


@app.post("/api/login")
def login(b: LoginBody, request: Request):
    global AUTH
    if CFG.get("no_login", False):
        raise HTTPException(403, "Login is disabled (--no-login)")
    ip = client_ip(request)
    if AUTH is None and not is_local_request(request):
        raise HTTPException(
            403,
            "No account exists yet. The first login must come from "
            "the server (localhost).",
        )
    if AUTH is None and not compare_digest(
        b.setup_token.strip().encode(), SETUP_TOKEN.encode()
    ):
        raise HTTPException(403, "Wrong setup code (see the server log)")
    username, password = clean_username(b.username), clean_password(b.password)
    if AUTH is None and len(password) < PASSWORD_MIN:
        raise HTTPException(
            422, f"The password must have at least {PASSWORD_MIN} characters"
        )
    wait = THROTTLE.attempt(ip)
    if wait > 0:
        seconds = ceil(wait)
        raise HTTPException(
            429,
            f"Too many attempts. Try again in {seconds} s",
            headers={"Retry-After": str(seconds)},
        )

    if not AUTH_LOCK.acquire(timeout=10):
        raise HTTPException(503, "Server busy, try again")
    try:
        created = False
        if AUTH is None:
            # The very first login ever defines the account.
            doc = {
                "username": username,
                "hash": make_hasher().hash(password),
                "created": round(time()),
            }
            write_auth(doc)
            AUTH = doc
            created = True
            log_event(
                f"Account created by the first login from {ip}",
                level="WARNING",
            )
        else:
            try:
                password_ok = VERIFIER.verify(AUTH["hash"], password)
            except (VerificationError, InvalidHashError):
                password_ok = False
            # The password is always checked, so a wrong username costs the same time.
            if not (password_ok and same_name(username, AUTH["username"])):
                log_event(f"Failed login from {ip}", level="WARNING")
                raise HTTPException(401, "Invalid username or password")
    finally:
        AUTH_LOCK.release()

    THROTTLE.reset(ip)
    token, ttl = new_session()
    response = JSONResponse({"ok": True, "created": created})
    response.set_cookie(
        COOKIE,
        token,
        max_age=ttl,
        httponly=True,
        samesite="strict",
        path="/",
        secure=CFG["secure_cookie"] or request.url.scheme == "https",
    )
    if not created:
        log_event(f"Login from {ip}", level="INFO")
    return response


@app.post("/api/logout")
def logout(_b: Empty, request: Request):
    drop_session(request)
    response = JSONResponse({"ok": True})
    response.delete_cookie(COOKIE, path="/")
    return response


class RecStartBody(Strict):
    interval_ms: int
    voltage: bool = True
    current: bool = True


@app.post("/api/record/start")
def record_start(b: RecStartBody):
    if not REC_MIN_MS <= b.interval_ms <= REC_MAX_MS:
        raise HTTPException(
            422, f"interval_ms: allowed range is {REC_MIN_MS} to {REC_MAX_MS}"
        )
    if not (b.voltage or b.current):
        raise HTTPException(422, "Select voltage and/or current to record")
    with REC_LOCK:
        if REC["active"]:
            raise HTTPException(409, "A recording is already running")
        now = time()
        columns = (
            ["time_utc", "elapsed_s"]
            + (["voltage_V"] if b.voltage else [])
            + (["current_A"] if b.current else [])
        )
        header = ",".join(columns) + "\n"
        try:
            REC_DIR.mkdir(parents=True, exist_ok=True)
            base = strftime("recording_%Y%m%d_%H%M%S", gmtime(now))
            name, n = f"{base}.csv", 1
            while (REC_DIR / name).exists():
                n += 1
                name = f"{base}_{n}.csv"
            fh = open(REC_DIR / name, "x", encoding="utf-8", newline="")  # noqa: SIM115
            fh.write(header)
            fh.flush()
        except OSError as e:
            raise HTTPException(
                500, f"Could not start the recording in {REC_DIR}: {e}"
            ) from e
        REC.update(
            active=True,
            fh=fh,
            name=name,
            start=now,
            end=None,
            interval_ms=b.interval_ms,
            voltage=b.voltage,
            current=b.current,
            rows=0,
            bytes=len(header),
            next_due=now,
            error=None,
        )
    log_event(f"Recording started: {name}, every {b.interval_ms} ms", level="INFO")
    return rec_status()


@app.post("/api/record/stop")
def record_stop(_b: Empty):
    with REC_LOCK:
        was_active = REC["active"]
        if was_active:
            rec_close()
    if was_active:
        log_event("Recording stopped", level="INFO")
    return rec_status()


@app.get("/api/record/files")
def record_files():
    try:
        paths = [
            p for p in REC_DIR.iterdir() if REC_NAME.fullmatch(p.name) and p.is_file()
        ]
    except OSError:
        paths = []
    files = []
    for p in sorted(paths, key=lambda q: q.name, reverse=True)[
        :30
    ]:  # names are UTC timestamps
        try:
            st = p.stat()
        except OSError:
            continue
        files.append({"name": p.name, "size": st.st_size, "mtime": round(st.st_mtime)})
    with REC_LOCK:
        active = REC["name"] if REC["active"] else None
    return {"files": files, "active": active}


@app.get("/api/record/download")
def record_download(name: str):
    if not REC_NAME.fullmatch(name):  # also rules out any path component
        raise HTTPException(404, "Recording not found")
    path = REC_DIR / name
    with (
        REC_LOCK
    ):  # rows are written under this lock, so the size always ends on a complete row
        try:
            size = path.stat().st_size
        except OSError:
            raise HTTPException(404, "Recording not found")

    def chunks():
        remaining = size
        with open(path, "rb") as f:
            while remaining > 0:
                data = f.read(min(65536, remaining))
                if not data:
                    break
                remaining -= len(data)
                yield data

    return StreamingResponse(
        chunks(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{name}"',
            "Content-Length": str(size),
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


def asset_version() -> str:
    """Short hash of the CSS and JS files, so browsers refetch them after a change."""
    h = sha256()
    for name in ("style.css", "script.js"):
        try:
            st = (STATIC_DIR / name).stat()
        except OSError:
            continue
        h.update(f"{name}:{st.st_mtime_ns}:{st.st_size}".encode())
    return h.hexdigest()[:12]


@app.get("/")
def index():
    try:
        html = INDEX_PATH.read_text(encoding="utf-8")
    except OSError as e:
        raise HTTPException(500, f"Cannot read {INDEX_PATH}: {e}") from e
    return HTMLResponse(html.replace("__ASSET_VERSION__", asset_version()))


app.mount("/static", StaticFiles(directory=STATIC_DIR, check_dir=False), name="static")


@app.get("/api/state")
def get_state():
    with DATA_LOCK:
        st, err = DATA["state"], DATA["error"]
    if st is None or err:
        raise HTTPException(503, err or "No data yet")
    return {**st, "sample_ms": CFG["sample_ms"], "history_s": CFG["history_s"]}


@app.get("/api/history")
def get_history(since: float = 0.0):
    """Return samples newer than `since` (the browser's latest Unix time)."""
    out = []
    with DATA_LOCK:
        for t, v, i in reversed(HIST):
            if t <= since:
                break
            out.append([t, v, i])
        actual = DATA["actual_ms"]
        server_time = time()
    out.reverse()
    return {
        "points": out,
        "server_time": server_time,
        "sample_ms": CFG["sample_ms"],
        "actual_ms": actual,
        "history_s": CFG["history_s"],
        "record": rec_status(),
    }


class SettingsBody(Strict):
    sample_ms: int | None = None


class SlotBody(Strict):
    action: str
    slot_id: str | None = None
    name: str | None = None


def slots_response() -> dict:
    with SETTINGS_LOCK:
        return {
            "active_slot": ACTIVE_SLOT,
            "slots": [
                {
                    "id": slot_id,
                    "name": slot["name"],
                    "settings": dict(slot["settings"]),
                }
                for slot_id, slot in SLOTS.items()
            ],
        }


def checked_slot_name(name: str | None) -> str:
    if name is None or not name.strip() or len(name.strip()) > 40:
        raise HTTPException(422, "Slot names must be 1 to 40 characters")
    if has_surrogate(name):
        raise HTTPException(422, "Slot name contains invalid characters")
    return name.strip()


@app.get("/api/slots")
def get_slots():
    return slots_response()


@app.post("/api/slots")
def manage_slots(b: SlotBody):
    with WRITE_LOCK:
        return change_slots(b)


def current_settings() -> dict:
    """What the supply is set to now, as profile settings."""
    with DATA_LOCK:
        current = DATA["state"]
        error = DATA["error"]
    if current is None or error:
        raise HTTPException(503, "No supply settings are available to save")
    if current["vset"] > CFG["vmax"] or current["iset"] > CFG["imax"]:
        # Such a slot would be rejected at the next start and stop the app.
        raise HTTPException(
            422,
            f"The supply is set to {current['vset']:.2f} V / {current['iset']:.3f} A, "
            f"above the software limit of {CFG['vmax']:g} V / {CFG['imax']:g} A. "
            "Lower the setpoint before saving.",
        )
    settings = {
        "voltage": current["vset"],
        "current": current["iset"],
        "ovp": current["ovp"],
        "ocp": current["ocp"],
        "beep": current["beep"],
        "sample_ms": CFG["sample_ms"],
    }
    if PROT["ovp"] is not None:
        settings["ovp_value"] = PROT["ovp"]
    if PROT["ocp"] is not None:
        settings["ocp_value"] = PROT["ocp"]
    return settings


def change_slots(b: SlotBody) -> dict:
    if b.action not in {"create", "rename", "switch", "save", "delete"}:
        raise HTTPException(
            422, "action must be create, rename, switch, save, or delete"
        )

    with SETTINGS_LOCK:
        slots = {
            slot_id: {**slot, "settings": dict(slot["settings"])}
            for slot_id, slot in SLOTS.items()
        }
        active = ACTIVE_SLOT

    if b.action == "create":
        name = checked_slot_name(b.name)
        if any(slot["name"].casefold() == name.casefold() for slot in slots.values()):
            raise HTTPException(409, "A slot with that name already exists")
        slot_id = uuid4().hex
        slots[slot_id] = {"name": name, "settings": current_settings()}
        save_slots(slot_id, slots)
        return slots_response()

    # "save" without a slot_id means the active slot
    slot_id = active if b.action == "save" and b.slot_id is None else b.slot_id
    if slot_id is None or slot_id not in slots:
        raise HTTPException(404, "Save slot not found")

    if b.action == "save":
        # Thresholds the app does not know are kept from the earlier save.
        slots[slot_id]["settings"].update(current_settings())
        save_slots(slot_id, slots)
        return slots_response()

    if b.action == "rename":
        name = checked_slot_name(b.name)
        if any(
            slot_id != b.slot_id and slot["name"].casefold() == name.casefold()
            for slot_id, slot in slots.items()
        ):
            raise HTTPException(409, "A slot with that name already exists")
        slots[b.slot_id]["name"] = name
        save_slots(active, slots)
        return slots_response()

    if b.action == "delete":
        if len(slots) == 1:
            raise HTTPException(409, "At least one save slot must remain")
        del slots[b.slot_id]
        # Deleting never writes to the supply; loading is a separate action.
        save_slots(next(iter(slots)) if b.slot_id == active else active, slots)
        return slots_response()

    writable()  # "switch": load the profile, also if it is already active
    settings = dict(slots[b.slot_id]["settings"])

    def apply(p):
        apply_settings(p, settings)
        return state(p)

    result = run(apply)
    sample_ms = settings.get("sample_ms", 250)
    save_slots(b.slot_id, slots)
    CFG["sample_ms"] = sample_ms
    result["sample_ms"] = sample_ms
    return {**slots_response(), "state": result}


@app.post("/api/settings")
def set_settings(b: SettingsBody):
    # Only changes how often the server polls the supply; nothing is written to the supply.
    if b.sample_ms is None:
        raise HTTPException(422, "Nothing to set")
    if not 100 <= b.sample_ms <= 5000:
        raise HTTPException(422, "sample_ms: allowed range is 100 to 5000")
    CFG["sample_ms"] = b.sample_ms
    return {"sample_ms": CFG["sample_ms"]}


@app.post("/api/set", dependencies=[Depends(writable)])
def set_values(b: SetBody):
    cmds = []
    if b.voltage is not None:
        cmds.append(f"VSET1:{checked('Voltage', b.voltage, CFG['vmax'], 'V', 2):05.2f}")
    if b.current is not None:
        cmds.append(f"ISET1:{checked('Current', b.current, CFG['imax'], 'A', 3):.3f}")
    if not cmds:
        raise HTTPException(422, "No valid value provided")

    def go(p):
        for c in cmds:
            p.io(c)
        return state(p)

    with WRITE_LOCK:
        return run(go)


@app.post("/api/output", dependencies=[Depends(writable)])
def set_output(b: OutBody):
    def switch_off(p):
        p.io("OUT0")
        return state(p)

    def switch_on(p):
        # The supply may still hold setpoints from the front panel or an earlier
        # run, so check what it really has before energizing the output.
        vset, iset = num(p.io("VSET1?", 5)), num(p.io("ISET1?", 5))
        if vset > CFG["vmax"] or iset > CFG["imax"]:
            raise HTTPException(
                422,
                f"Output stays off: the supply is set to {vset:.2f} V / {iset:.3f} A, "
                f"above the software limit of {CFG['vmax']:g} V / {CFG['imax']:g} A. "
                "Set lower values first.",
            )
        p.io("OUT1")
        return state(p)

    if not b.on:
        return run(switch_off)  # switching off never waits for other operations
    with WRITE_LOCK:
        return run(switch_on)


@app.post("/api/flags", dependencies=[Depends(writable)])
def set_flags(b: FlagBody):
    cmds = [f"{k.upper()}{int(v)}" for k, v in b.model_dump().items() if v is not None]
    if not cmds:
        raise HTTPException(422, "Nothing to set")

    def go(p):
        for c in cmds:
            p.io(c)
        return state(p)

    with WRITE_LOCK:
        return run(go)


@app.post("/api/protection", dependencies=[Depends(writable)])
def set_protection(b: ProtBody):
    # Manual format: OVP1:1.23 (2 decimals), OCP1:1.234 (3 decimals).
    cmds = []
    if b.ovp_value is not None:
        v = checked("OVP voltage", b.ovp_value, HW_V, "V", 2)
        cmds.append((f"OVP1:{v:.2f}", "ovp", v))
    if b.ocp_value is not None:
        i = checked("OCP current", b.ocp_value, HW_I, "A", 3)
        cmds.append((f"OCP1:{i:.3f}", "ocp", i))
    if not cmds:
        raise HTTPException(422, "No valid value provided")

    def go(p):
        for cmd, key, val in cmds:
            p.io(cmd)
            PROT[key] = val
        return state(p)

    with WRITE_LOCK:
        return run(go)


def main():
    global \
        ACTIVE_SLOT, \
        AUTH, \
        AUTH_PATH, \
        REC_DIR, \
        REC_MAX_BYTES, \
        SAVED_SETTINGS, \
        SETTINGS_PATH, \
        SLOTS
    init(autoreset=True)
    a = ArgumentParser(
        description="Web control for a Korad KA3005P bench power supply.",
    )
    a.add_argument(
        "--serial",
        help="Serial port (default: automatic; for example /dev/ttyACM0 or COM3)",
    )
    a.add_argument("--baud", type=int, default=9600)
    a.add_argument(
        "--gap",
        type=float,
        default=0.06,
        help="Pause between commands in seconds",
    )
    a.add_argument(
        "--retry-seconds",
        type=float,
        default=5.0,
        help="Wait this many seconds before retrying an offline supply (>0, <=3600)",
    )
    a.add_argument(
        "--bind",
        default="0.0.0.0",
        help="Address on which the web server listens",
    )
    a.add_argument("--http-port", type=int, default=8000)
    a.add_argument(
        "--allow",
        default="192.168.178.0/24,127.0.0.1,::1",
        help="Allowed client networks, comma-separated (host bits are ignored)",
    )
    a.add_argument(
        "--allow-any",
        action="store_true",
        help="Disable the IP restriction completely",
    )
    a.add_argument(
        "--trusted-proxy",
        action="append",
        default=[],
        metavar="NET",
        help="Address or network of a reverse proxy whose client-address header is "
        "believed (repeatable, comma-separated allowed; for example 127.0.0.1). "
        "The IP allowlist and the login lockout then use the real client address",
    )
    a.add_argument(
        "--proxy-header",
        default="X-Forwarded-For",
        help="Header in which the trusted proxy puts the client address "
        "(default X-Forwarded-For; Cloudflare: CF-Connecting-IP; nginx: X-Real-IP)",
    )
    a.add_argument(
        "--allow-host",
        action="append",
        default=[],
        help="Additional hostname for the Host header",
    )
    a.add_argument(
        "--max-voltage",
        type=float,
        default=HW_V,
        help="Software-Limit in V (max. 30)",
    )
    a.add_argument(
        "--max-current",
        type=float,
        default=HW_I,
        help="Software-Limit in A (max. 5)",
    )
    a.add_argument(
        "--read-only",
        action="store_true",
        help="Display status only; disable writes",
    )
    a.add_argument(
        "--config",
        type=Path,
        default=Path(__file__).with_name("config.json"),
        help="Settings file (default: config.json beside this script)",
    )
    a.add_argument(
        "--auth-file",
        type=Path,
        default=Path(__file__).with_name("auth.json"),
        help="Account file with the Argon2id hash (default: auth.json beside this script)",
    )
    a.add_argument(
        "--no-login",
        action="store_true",
        help="Disable login authentication (only use on a trusted network)",
    )
    a.add_argument(
        "--record-dir",
        type=Path,
        default=Path(__file__).with_name("recordings"),
        help="Folder for CSV recordings (default: recordings beside this script)",
    )
    a.add_argument(
        "--record-max-mb",
        type=float,
        default=50,
        help="A recording stops by itself at this file size in MB (0.1-10240, default 50)",
    )
    a.add_argument(
        "--session-hours",
        type=float,
        default=12,
        help="Lifetime of a login session in hours (0.1-720)",
    )
    a.add_argument(
        "--ssl-certfile",
        type=Path,
        help="TLS certificate (PEM); together with --ssl-keyfile serves HTTPS",
    )
    a.add_argument("--ssl-keyfile", type=Path, help="TLS private key (PEM)")
    a.add_argument(
        "--secure-cookie",
        action="store_true",
        help="Always mark the session cookie Secure (use behind a TLS-terminating proxy)",
    )
    a.add_argument(
        "--allow-http",
        action="store_true",
        help="Permit unencrypted HTTP on a non-loopback --bind address "
        "(password and session cookie can be sniffed)",
    )
    a.add_argument(
        "--sample-ms",
        type=int,
        help="Server to supply polling interval in ms (100-5000); the serial link limits the real rate",
    )
    a.add_argument(
        "--status-ms",
        type=int,
        default=1000,
        help="Interval for reading setpoints and status in ms (250-10000)",
    )
    a.add_argument(
        "--history-seconds",
        type=int,
        default=300,
        help="History kept on the server in seconds (15-3600)",
    )
    o = a.parse_args()

    if not 0 < o.max_voltage <= HW_V or not 0 < o.max_current <= HW_I:
        a.error(
            f"--max-voltage must be in (0, {HW_V:g}] and --max-current in (0, {HW_I:g}]"
        )
    if not 250 <= o.status_ms <= 10000:
        a.error("--status-ms must be between 250 and 10000")
    if not 0 < o.retry_seconds <= 3600:
        a.error("--retry-seconds must be greater than 0 and at most 3600")
    if not 15 <= o.history_seconds <= 3600:
        a.error("--history-seconds must be between 15 and 3600")
    if not 0.1 <= o.record_max_mb <= 10240:
        a.error("--record-max-mb must be between 0.1 and 10240")
    if not 0.1 <= o.session_hours <= 720:
        a.error("--session-hours must be between 0.1 and 720")
    proxies = []
    try:
        for chunk in o.trusted_proxy:
            proxies += [
                ip_network(x.strip(), strict=False) for x in chunk.split(",") if x.strip()
            ]
    except ValueError as e:
        a.error(f"--trusted-proxy: {e}")
    if any(n.prefixlen == 0 for n in proxies):
        a.error("--trusted-proxy must not cover every address (0.0.0.0/0 or ::/0)")
    if not regex_compile(r"[A-Za-z0-9-]+").fullmatch(o.proxy_header):
        a.error("--proxy-header is not a valid header name")
    missing = [
        str(p)
        for p in (INDEX_PATH, STATIC_DIR / "style.css", STATIC_DIR / "script.js")
        if not p.is_file()
    ]
    if missing:
        a.error(f"Frontend files missing: {', '.join(missing)}")
    if not any(STATIC_DIR.glob("fonts/*/*.woff2")):
        log_event(
            f"No fonts in {STATIC_DIR / 'fonts'}: the page falls back to system fonts.",
            level="WARNING",
        )
    if bool(o.ssl_certfile) != bool(o.ssl_keyfile):
        a.error("--ssl-certfile and --ssl-keyfile must be given together")
    bind_ip = parse_ip(o.bind)
    loopback = o.bind == "localhost" or (bind_ip is not None and bind_ip.is_loopback)
    if not (loopback or o.ssl_certfile or o.allow_http):
        a.error(
            f"Refusing unencrypted HTTP on {o.bind}. Use --ssl-certfile/--ssl-keyfile, "
            "or --bind 127.0.0.1 behind a TLS proxy (with --secure-cookie), "
            "or accept the risk with --allow-http"
        )
    try:
        nets = [
            ip_network(x.strip(), strict=False) for x in o.allow.split(",") if x.strip()
        ]
    except ValueError as e:
        a.error(f"--allow: {e}")

    try:
        active_slot, slots = load_slots(o.config, o.max_voltage, o.max_current)
    except ValueError as e:
        a.error(str(e))
    settings = slots[active_slot]["settings"]
    sample_ms = (
        o.sample_ms if o.sample_ms is not None else settings.get("sample_ms", 250)
    )
    if not 100 <= sample_ms <= 5000:
        a.error("--sample-ms must be between 100 and 5000")

    AUTH_PATH = o.auth_file
    REC_DIR = o.record_dir
    REC_MAX_BYTES = int(o.record_max_mb * 1024 * 1024)
    if o.no_login:
        AUTH = None
    else:
        try:
            AUTH = load_auth(AUTH_PATH)
        except ValueError as e:
            a.error(str(e))
    SETTINGS_PATH = o.config
    ACTIVE_SLOT, SLOTS = active_slot, slots
    SAVED_SETTINGS = dict(settings)
    CFG.update(
        serial=o.serial,
        baud=o.baud,
        gap=o.gap,
        retry_s=o.retry_seconds,
        allow_any=o.allow_any,
        nets=nets,
        hosts=set(o.allow_host),
        proxies=proxies,
        proxy_header=o.proxy_header,
        vmax=o.max_voltage,
        imax=o.max_current,
        read_only=o.read_only,
        sample_ms=sample_ms,
        status_s=o.status_ms / 1000,
        history_s=o.history_seconds,
        session_s=int(o.session_hours * 3600),
        secure_cookie=o.secure_cookie or bool(o.ssl_certfile),
        no_login=o.no_login,
    )
    if o.no_login:
        log_event(
            "WARNING: --no-login disables authentication; every allowed client can control the supply.",
            level="WARNING",
        )
    elif AUTH is None:
        log_event(
            "No account exists yet: the FIRST login creates it, and it is only accepted from "
            "localhost (open http(s)://localhost:PORT on the server, or use an SSH tunnel).",
            level="WARNING",
        )
        log_event(f"Setup code: {SETUP_TOKEN}", level="WARNING")
    if not (o.ssl_certfile or o.secure_cookie):
        log_event(
            "No TLS: password and session cookie travel unencrypted. Use --ssl-certfile/--ssl-keyfile "
            "or a TLS proxy (then add --secure-cookie).",
            level="WARNING",
        )
    if proxies:
        log_event(
            f"Trusted proxies: {', '.join(map(str, proxies))}; client address from "
            f"{o.proxy_header}. The proxy must overwrite this header, and port "
            f"{o.http_port} must not be reachable except through it.",
            level="INFO",
        )
        if not (o.ssl_certfile or o.secure_cookie):
            log_event(
                "A proxy is trusted but --secure-cookie is not set: the session cookie "
                "is only marked Secure on direct HTTPS connections.",
                level="WARNING",
            )
    if o.allow_any:
        log_event(
            "WARNING: --allow-any allows every reachable network client to control the supply.",
            level="WARNING",
        )
    else:
        log_event(
            f"Allowed networks: {', '.join(map(str, nets))}",
            level="INFO",
        )
    uvicorn_run(
        app,
        host=o.bind,
        port=o.http_port,
        proxy_headers=False,
        log_level="info",
        ssl_certfile=str(o.ssl_certfile) if o.ssl_certfile else None,
        ssl_keyfile=str(o.ssl_keyfile) if o.ssl_keyfile else None,
    )


if __name__ == "__main__":
    main()
