"""Prepare an explicitly approved managed-admission environment, never a key."""
import json
import os
import re
import stat
import tempfile
from pathlib import Path
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from zog.host_identify import managed, signatures, storage
from ...models import Host, HostIdentity, ManagedAdmission


def private_path(value):
    # Plain systemd EnvironmentFile value, no shell quoting or interpolation.
    p = Path(value)
    if (not p.is_absolute() or str(p) != value or ".." in p.parts
            or not re.fullmatch(r"/[a-zA-Z0-9_./-]+", value)):
        raise ValueError("Use an absolute plain protected file path")
    storage.directory(p.parent)
    return p


def read_private(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Expected a protected regular file")
    return storage.read_owned(path, 0o600)


def publish(path, data):
    """Publish once, without replacing any existing file or inode."""
    if os.path.lexists(path):
        if read_private(path) != data:
            raise ValueError("Existing configuration differs; explicit reconciliation required")
        return "unchanged"
    fd, name = tempfile.mkstemp(prefix=".managed-admission-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(name, path, follow_symlinks=False)
        except FileExistsError:
            if read_private(path) != data:
                raise ValueError("Concurrent conflicting configuration")
            return "unchanged"
    finally:
        os.unlink(name)
        storage.sync_directory(path.parent)
    return "prepared"


class Command(BaseCommand):
    help = ("Prepare a reviewed managed-admission environment file as the station "
            "service account; no key creation, enrollment or service restart")

    def add_arguments(self, parser):
        for name in ("host-id", "host-fingerprint", "authority-id", "registry-id",
                     "expected-origin", "expected-key-id", "signing-key-file", "output"):
            parser.add_argument("--" + name, required=True)

    def handle(self, *args, **o):
        try:
            host_id = managed.identifier(o["host_id"])
            authority_id = managed.identifier(o["authority_id"])
            fp, expected = o["host_fingerprint"], o["expected_key_id"]
            registry = o["registry_id"]
            if (not re.fullmatch(r"[a-f0-9]{64}", fp)
                    or not re.fullmatch(r"[a-f0-9]{64}", expected)
                    or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", registry)):
                raise ValueError("Invalid independently approved identity")
            origin = signatures.origin(settings.HOST_IDENTITY_ORIGIN)
            if origin != o["expected_origin"]:
                raise ValueError("Station origin differs from approved origin")
            path = private_path(o["signing_key_file"])
            output = private_path(o["output"])
            if path == output:
                raise ValueError("Configuration must not replace signer")
            key = serialization.load_pem_private_key(read_private(path), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError("Ed25519 control signer required")
            if signatures.fingerprint(key.public_key()) != expected:
                raise ValueError("Signer differs from independently approved fingerprint")
            if expected == fp:
                raise ValueError("Control signer must not be the Host identity key")
            # Refuse known archive/certificate signer paths rather than reuse them.
            other = [getattr(settings, "HOST_CERTIFICATE_ASSIGNMENT_SIGNING_KEY_FILE", "")]
            archive = getattr(settings, "HOST_ARCHIVE_CONFIGURATION", "")
            if archive:
                other.append(json.loads(Path(archive).read_text())["private_key_file"])
            for item in other:
                if item and Path(item).resolve() == path.resolve():
                    raise ValueError("Control signer must be dedicated")
            values = {
                "HOST_MANAGED_AUTHORITY_ID": authority_id,
                "HOST_MANAGED_SIGNING_KEY_FILE": str(path),
                "HOST_MANAGED_EXPECTED_KEY_ID": expected,
                "HOST_MANAGED_REGISTRY_ID": registry,
            }
            for name, value in values.items():
                current = getattr(settings, name, "")
                if current and current != value:
                    raise ValueError("Existing managed configuration conflicts")
            if getattr(settings, "HOST_MANAGED_ADMISSION_ENABLED", False) and any(
                    not getattr(settings, name, "") for name in
                    ("HOST_MANAGED_AUTHORITY_ID", "HOST_MANAGED_SIGNING_KEY_FILE")):
                raise ValueError("Enabled station has incomplete configuration")
            # Read only: neither this operation nor identical reruns update
            # enrollment, security audit, Host records or managed history.
            # Work fences configuration/registry writers during installation.
            with transaction.atomic():
                host = Host.objects.filter(pk=host_id, archived_at__isnull=True).first()
                identity = HostIdentity.objects.filter(host_id=host_id, pk=fp,
                                                       status="approved").first()
                if (host is None or identity is None or
                        signatures.fingerprint(signatures.public_key(identity.public_key)) != fp):
                    raise ValueError("Existing approved Host identity required")
                if ManagedAdmission.objects.exclude(authority_id=authority_id,
                                                     registry_id=registry).exists():
                    raise ValueError("Retained managed history conflicts with selection")
                row = ManagedAdmission.objects.filter(host_id=host_id).first()
                if row is not None and row.fingerprint != fp:
                    raise ValueError("Retained Host admission fingerprint conflicts")
                values["HOST_MANAGED_ADMISSION_ENABLED"] = "1"
                data = "".join(f"{k}={v}\n" for k, v in values.items()).encode("ascii")
                status = publish(output, data)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError):
            # No key bytes, path contents or exception arguments in output.
            raise CommandError("Managed admission configuration refused; verify approved input, protected files and existing registry") from None
        self.stdout.write(json.dumps({"status": status, "host_id": host_id,
            "host_fingerprint": fp, "registry_id": registry, "origin": origin,
            "authority_id": authority_id, "signer_fingerprint": expected,
            "service_restarted": False, "host_changed": False}, sort_keys=True))
