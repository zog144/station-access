"""Opt-in local serving-process managed-admission evidence; no HTTP endpoint."""
import hashlib
import json
import os
import re
import sys
import threading
from pathlib import Path
from django.conf import settings


def _module(name):
    module = sys.modules[name]
    path = Path(module.__file__).resolve(strict=True)
    return {"name": name, "path": str(path),
            "disk_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def _identity(path):
    st = Path(path).stat()
    return {"device": st.st_dev, "inode": st.st_ino}


def snapshot(phase):
    # Validate public fields before logging, never include exception details,
    # private key path, secret settings, environment or database contents.
    from zog.host_identify import managed, signatures
    from zog.station_access.host_registry import managed_views
    out = {"schema": "zog-station-managed-settings-v1", "phase": phase,
           "pid": os.getpid(), "ppid": os.getppid(), "uid": os.geteuid(),
           "gid": os.getegid(), "status": "invalid"}
    try:
        out["start_ticks"] = int(Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()[19])
        out["boot_id"] = str(managed.identifier(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))
        invocation = os.environ.get("INVOCATION_ID", "")
        out["invocation_id"] = invocation if re.fullmatch("[0-9a-f]{32}", invocation) else None
        out["settings_module"] = _module(settings.SETTINGS_MODULE)
        out["handler_module"] = _module(managed_views.__name__)
        out["state_identity"] = _identity(settings.STATE_DIRECTORY)
        out["database_identity"] = _identity(settings.DATABASES["default"]["NAME"])
        enabled = settings.HOST_MANAGED_ADMISSION_ENABLED
        if type(enabled) is not bool:
            return out
        out["admission_enabled"] = enabled
        origin = settings.HOST_IDENTITY_ORIGIN
        authority = settings.HOST_MANAGED_AUTHORITY_ID
        registry = settings.HOST_MANAGED_REGISTRY_ID
        expected = settings.HOST_MANAGED_EXPECTED_KEY_ID
        out["origin"] = signatures.origin(origin) if origin else None
        out["authority_id"] = managed.identifier(authority) if authority else None
        out["registry_id"] = registry if re.fullmatch("[a-z][a-z0-9-]{0,63}", registry) else None
        out["expected_signer_fingerprint"] = expected if re.fullmatch("[0-9a-f]{64}", expected) else None
        out["signer_fingerprint"] = None
        if settings.HOST_MANAGED_SIGNING_KEY_FILE:
            key = managed_views.signer()
            out["signer_fingerprint"] = signatures.fingerprint(key.public_key())
        if not enabled:
            out["status"] = "disabled"
        elif all(out[k] for k in ("origin", "authority_id", "registry_id", "expected_signer_fingerprint")) and (
                out["signer_fingerprint"] == out["expected_signer_fingerprint"]):
            out["status"] = "pinned"
    except Exception:
        # A missing/invalid report is a rollout HOLD, not a new serving failure.
        pass
    return out


def emit(phase):
    if os.environ.get("STATION_ACCESS_MANAGED_SETTINGS_REPORT") != "1":
        return
    try:
        raw = ("STATION_MANAGED_SETTINGS " + json.dumps(snapshot(phase), sort_keys=True,
               separators=(",", ":")) + "\n").encode("ascii")
        # Single bounded local write; no user-controlled HTTP response.
        if len(raw) <= 4096:
            os.write(2, raw)
    except Exception:
        pass


def wrap_wsgi(application):
    # At import/startup this is the serving process or a preloading master.
    # A prefork child's first request repeats the read from its own settings,
    # after worker initialization. Even a non-preloaded worker emits both.
    emit("wsgi-startup")
    reported_pid = None
    lock = threading.Lock()
    def reset():
        nonlocal lock, reported_pid
        lock = threading.Lock()
        reported_pid = None
    if hasattr(os, "register_at_fork"):
        os.register_at_fork(after_in_child=reset)
    def wrapped(environ, start_response):
        nonlocal reported_pid
        if os.environ.get("STATION_ACCESS_MANAGED_SETTINGS_REPORT") == "1" and reported_pid != os.getpid():
            with lock:
                if reported_pid != os.getpid():
                    emit("wsgi-first-request")
                    reported_pid = os.getpid()
        return application(environ, start_response)
    return wrapped
