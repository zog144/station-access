"""Disposable installed-package fixture for shared DNS process acceptance.

This helper owns synthetic input rows and a persistent fake provider.  It never
loads source-tree tests, decrypts a credential, or contacts DNS, AWS or a provider.
The worker, manual controller, Django transactions, evidence gate, protected lock
and network-register ledgers are the installed implementations.  Parent processes
coordinate real contention and SIGKILL through inherited pipe descriptors.

The synthetic signed-report and inventory projections are inputs to the real
evidence gate; this fixture does not claim native signature/vault acceptance.
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import sqlite3
import stat
import sys
import time
import uuid
from unittest.mock import patch


SCHEMA = 1
PURPOSE = "disposable-shared-dns-process-fixture"
SCOPES = ("primary", "additional", "additional-second")
ACCOUNT = "a" * 32
ZONE = "fixture-zone"
DOMAIN = "example.test"
ADDRESS = "8.8.8.8"  # Synthetic global-address evidence; never contacted.
FINGERPRINT = "a" * 64
MANIFEST = "fixture.json"
IMPLEMENTATION_MODULES = (
    "zog.station_access",
    "zog.station_access.host_registry.dns_controller_lock",
    "zog.station_access.host_registry.dns_reconcile",
    "zog.network_register",
    "zog.network_register.scheduled_worker",
    "zog.host_identify",
)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def loaded_runtime_modules():
    """Record modules this child actually used, without importing new ones."""
    if not sys.flags.isolated or sys.prefix == sys.base_prefix:
        raise RuntimeError("Fixture actions require isolated Python in a virtual environment")
    prefix = Path(sys.prefix).resolve()
    result = {}
    for name in IMPLEMENTATION_MODULES:
        module = sys.modules.get(name)
        if module is None:
            continue
        origin = getattr(module, "__file__", None)
        if not origin:
            raise RuntimeError("Loaded implementation has no file origin: " + name)
        path = Path(origin).resolve(strict=True)
        if not path.is_relative_to(prefix) or not path.is_file():
            raise RuntimeError("Loaded implementation escaped selected runtime: " + name)
        result[name] = dict(path=str(path), sha256=sha256(path.read_bytes()))
    return result


def exclusive_json(path, value):
    data = encoded(value) + b"\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def file_identity(path, *, digest=True):
    value = path.lstat()
    result = dict(device=value.st_dev, inode=value.st_ino, uid=value.st_uid,
                  gid=value.st_gid, mode=stat.S_IMODE(value.st_mode),
                  nlink=value.st_nlink, size=value.st_size)
    if digest:
        if not stat.S_ISREG(value.st_mode):
            raise ValueError("Fixture snapshot expected a regular file")
        result["sha256"] = sha256(path.read_bytes())
    return result


def guard_fixture(root):
    """Never let a helper action select an arbitrary existing station root."""
    info = root.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("Expected protected current-user disposable fixture")
    marker = root / MANIFEST
    info = marker.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
            or info.st_size > 65536):
        raise ValueError("Invalid disposable fixture marker")
    manifest = json.loads(marker.read_text(encoding="utf-8"))
    if (manifest.get("schema") != SCHEMA or manifest.get("purpose") != PURPOSE
            or manifest.get("synthetic_fixture_only") is not True
            or manifest.get("root") != str(root)
            or str(uuid.UUID(manifest["fixture_id"])) != manifest["fixture_id"]
            or manifest.get("config", {}).get("state_directory")
            != str(root / "controller")
            or set(manifest.get("ledger_paths", {})) != set(SCOPES)):
        raise ValueError("Disposable fixture identity mismatch")
    for relative in manifest["ledger_paths"].values():
        path = Path(relative)
        if path.is_absolute() or ".." in path.parts or path.parent != Path("controller"):
            raise ValueError("Invalid fixture ledger path")
    for directory in (root / "station", root / "controller", root / "receipts"):
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError("Invalid disposable fixture directory")
    return manifest


def prohibit_network():
    """Catch an accidentally un-injected external provider/collector path."""
    def audit(event, args):
        if event == "socket.__new__" and args[1] in (socket.AF_INET, socket.AF_INET6):
            raise RuntimeError("Network access is forbidden in the DNS fixture")
        if event == "socket.getaddrinfo":
            raise RuntimeError("Name resolution is forbidden in the DNS fixture")
    sys.addaudithook(audit)


def configure_django(root):
    # Never inherit real station paths or optional activation from the shell.
    os.environ.update({
        "DJANGO_SETTINGS_MODULE": "zog.station_access.project.settings",
        "STATION_ACCESS_STATE_DIRECTORY": str(root / "station"),
        "HOST_DNS_CONFIGURATION": str(root / "controller" / "configuration.json"),
        "HOST_VAULT_CONFIGURATION": "",
        "HOST_ARCHIVE_CONFIGURATION": "",
        "ARCHIVE_MIRROR_CONFIGURATION": "",
        "HOST_MANAGED_ADMISSION_ENABLED": "0",
        "HOST_CERTIFICATE_ASSIGNMENT_ENABLED": "0",
        "HOST_DEPLOY_JOBS_ENABLED": "0",
        "STATION_ACCESS_WORKSPACE_LAUNCH_ENABLED": "0",
        "STATION_ACCESS_APPLICATION_PROGRESS_ENABLED": "0",
    })
    import django
    from django.conf import settings
    if settings.configured and Path(settings.STATE_DIRECTORY) != root / "station":
        raise ValueError("A process may open only one fixture database")
    django.setup()


@contextmanager
def provider_transaction(path):
    db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True,
                         timeout=5, isolation_level=None)
    try:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        yield db
        db.execute("COMMIT")
    finally:
        db.close()


def initialize_provider(root, initial_record):
    path = root / "provider.sqlite3"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    with provider_transaction(path) as db:
        db.execute("CREATE TABLE records (scope TEXT NOT NULL, id TEXT NOT NULL, "
                   "body TEXT NOT NULL, PRIMARY KEY (scope, id))")
        db.execute("CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                   "category TEXT NOT NULL, scope TEXT NOT NULL, method TEXT NOT NULL, "
                   "pid INTEGER NOT NULL, accepted INTEGER NOT NULL, record_id TEXT, "
                   "idempotency_key TEXT, detail TEXT NOT NULL)")
        db.execute("INSERT INTO records VALUES (?,?,?)",
                   ("primary", initial_record["id"], encoded(initial_record).decode()))


class Rendezvous:
    def __init__(self, *, scope=None, stage=None, ready_fd=None, release_fd=None):
        self.scope, self.stage = scope, stage
        self.ready_fd, self.release_fd = ready_fd, release_fd
        self.used = False

    def meet(self, scope, stage, event_id):
        if self.used or (scope, stage) != (self.scope, self.stage):
            return
        self.used = True
        message = encoded(dict(pid=os.getpid(), scope=scope, stage=stage,
                               event_id=event_id,
                               runtime_modules=loaded_runtime_modules())) + b"\n"
        limit = min(4096, os.fpathconf(self.ready_fd, "PC_PIPE_BUF"))
        if len(message) > limit:
            raise RuntimeError("Fixture rendezvous evidence exceeds atomic pipe bound")
        if os.write(self.ready_fd, message) != len(message):
            raise RuntimeError("Fixture rendezvous evidence was not written completely")
        ready, _, _ = select.select([self.release_fd], [], [], 45)
        if not ready or os.read(self.release_fd, 1) != b"1":
            raise RuntimeError("Fixture rendezvous was not released")


class PersistentProvider:
    """Every attempt is retained, including a rejected duplicate dispatch."""
    def __init__(self, root, scope, rendezvous):
        if scope not in SCOPES:
            raise ValueError("Unknown synthetic provider scope")
        self.path, self.scope, self.rendezvous = root / "provider.sqlite3", scope, rendezvous

    def event(self, db, category, method, *, accepted=True, record_id=None,
              idempotency_key=None, detail=None):
        cursor = db.execute(
            "INSERT INTO events (category,scope,method,pid,accepted,record_id,"
            "idempotency_key,detail) VALUES (?,?,?,?,?,?,?,?)",
            (category, self.scope, method, os.getpid(), int(accepted), record_id,
             idempotency_key, encoded(detail or {}).decode()))
        return cursor.lastrowid

    def get_zone(self, zone):
        from zog.network_register.contracts import NetworkError
        with provider_transaction(self.path) as db:
            self.event(db, "read", "get_zone", accepted=zone == ZONE,
                       detail=dict(zone=zone))
        if zone != ZONE:
            raise NetworkError("conflict")
        return dict(id=ZONE, name=DOMAIN, account=dict(id=ACCOUNT), status="active")

    def list_records(self, zone, cursor=None):
        from zog.network_register.contracts import NetworkError, Page
        accepted = zone == ZONE and cursor is None
        with provider_transaction(self.path) as db:
            event_id = self.event(db, "read", "list_records", accepted=accepted,
                                  detail=dict(zone=zone, cursor=cursor))
            rows = [json.loads(row[0]) for row in db.execute(
                "SELECT body FROM records WHERE scope=? ORDER BY id", (self.scope,))]
        if not accepted:
            raise NetworkError("validation")
        # No SQLite transaction is held while the parent runs another process.
        self.rendezvous.meet(self.scope, "list", event_id)
        return Page(tuple(rows), None)

    def mutate(self, method, zone, record_id, snapshot, marker, idempotency_key):
        from zog.network_register.contracts import NetworkError
        failure = None
        result = None
        with provider_transaction(self.path) as db:
            repeated = db.execute(
                "SELECT 1 FROM events WHERE category='write' AND scope=? "
                "AND idempotency_key=? LIMIT 1", (self.scope, idempotency_key)).fetchone()
            rows = {row[0]: json.loads(row[1]) for row in db.execute(
                "SELECT id,body FROM records WHERE scope=?", (self.scope,))}
            if zone != ZONE:
                failure = "wrong-zone"
            elif repeated:
                failure = "duplicate-dispatch"
            elif method in ("update", "delete") and record_id not in rows:
                failure = "missing-record"
            elif method == "create" and any(row["name"] == snapshot.name for row in rows.values()):
                failure = "duplicate-name"
            if failure is None:
                if method == "create":
                    record_id = self.scope + "-" + uuid.uuid4().hex
                if method == "delete":
                    db.execute("DELETE FROM records WHERE scope=? AND id=?",
                               (self.scope, record_id))
                else:
                    result = dict(id=record_id, name=snapshot.name, type="A",
                                  content=snapshot.address, ttl=snapshot.ttl,
                                  proxied=False, comment=marker)
                    db.execute("INSERT INTO records VALUES (?,?,?) ON CONFLICT(scope,id) "
                               "DO UPDATE SET body=excluded.body",
                               (self.scope, record_id, encoded(result).decode()))
            event_id = self.event(
                db, "write", method, accepted=failure is None, record_id=record_id,
                idempotency_key=idempotency_key,
                detail=dict(zone=zone, failure=failure, record=result))
        if failure is not None:
            raise NetworkError("conflict")
        # The fake provider has durably applied the mutation.  The real engine's
        # operation is still dispatching, because no response has returned yet.
        self.rendezvous.meet(self.scope, "mutation", event_id)
        return result

    def create_record(self, zone, snapshot, *, marker, idempotency_key):
        return self.mutate("create", zone, None, snapshot, marker, idempotency_key)

    def update_record(self, zone, record_id, snapshot, *, marker, idempotency_key):
        return self.mutate("update", zone, record_id, snapshot, marker, idempotency_key)

    def delete_record(self, zone, record_id, *, idempotency_key):
        return self.mutate("delete", zone, record_id, None, None, idempotency_key)


class SyntheticCollector:
    def authority(self, connection, binding):
        from zog.network_register.evidence import AuthorityEvidence, AuthoritativeAnswer
        now = time.time()
        return AuthorityEvidence(
            connection.owner_id, connection.id, connection.revision,
            connection.credential_ref, binding.id, binding.revision,
            binding.zone_id, binding.zone_name, binding.prefix, binding.nameservers,
            now, tuple(AuthoritativeAnswer(ns, binding.zone_name, True, now, True)
                       for ns in binding.nameservers))


@contextmanager
def synthetic_runtime(root, rendezvous):
    from zog.station_access.host_registry import dns_shared, dns_destinations
    shared_runtime = dns_shared.open_runtime
    destination_runtime = dns_destinations.runtime
    collector = SyntheticCollector()

    def open_shared(config, directory, **kwargs):
        kwargs.update(collector=collector, provider_factory=lambda _: PersistentProvider(
            root, "primary", rendezvous))
        return shared_runtime(config, directory, **kwargs)

    def open_destination(destination, directory, **kwargs):
        kwargs.update(collector=collector, provider_factory=lambda _: PersistentProvider(
            root, destination.pk, rendezvous))
        return destination_runtime(destination, directory, **kwargs)

    with ExitStack() as stack:
        stack.enter_context(patch.object(dns_shared, "open_runtime", open_shared))
        stack.enter_context(patch.object(dns_destinations, "runtime", open_destination))
        yield


def prepare_fixture(root):
    if root.exists() or root.is_symlink():
        raise ValueError("Fixture preparation requires an absent root")
    root.mkdir(mode=0o700)
    for name in ("station", "controller", "receipts"):
        (root / name).mkdir(mode=0o700)
    (root / "controller" / "network-register").mkdir(mode=0o700)
    configure_django(root)
    from django.contrib.auth import get_user_model
    from django.core.management import call_command
    from django.db import connections
    from django.utils import timezone
    from zog.network_register.ledger import OperationLedger
    from zog.network_register.state import save
    from zog.network_register.store import SqliteStateStore
    from zog.station_access.host_registry import dns_cutover, dns_destinations
    from zog.station_access.host_registry.dns_controller_lock import initialize_lock
    from zog.station_access.host_registry.dns_evidence import selection, RegistryEvidenceSource
    from zog.station_access.host_registry.models import (
        DnsAssignment, DnsDestination, Host, HostIdentity, InventoryScan, ProviderCredential,
    )

    # Normal committed application migrations; no test runner or outer TestCase
    # transaction exists.  Every later interpreter opens this same on-disk DB.
    call_command("migrate", interactive=False, verbosity=0, skip_checks=True)
    now = timezone.now()
    owner = get_user_model().objects.create_superuser("synthetic-dns-owner", password=None)
    credential = ProviderCredential.objects.create(
        label="Synthetic process fixture", provider="cloudflare", account_id=ACCOUNT,
        key_id="synthetic-not-decrypted", ciphertext="synthetic-not-decrypted", revision=1)
    cloud = dict(account_id="123456789012", region="us-east-1", instance_id="i-synthetic")
    host = Host.objects.create(
        provider="aws", **cloud, signed_dns_report=dict(cloud=cloud, public_ip=ADDRESS),
        signed_dns_fingerprint=FINGERPRINT, signed_dns_observed_at=now,
        aws_checked_at=now, aws_observation=dict(
            cloud=cloud, observed_at=now.isoformat(), public_ip=ADDRESS, state="running"))
    HostIdentity.objects.create(
        host=host, fingerprint=FINGERPRINT, public_key="synthetic-input-projection",
        status="approved", approved_by="synthetic-fixture",
        approved_at=now - timedelta(seconds=5))
    assignment = DnsAssignment.objects.create(
        host=host, name="compiler.hosts." + DOMAIN, owner_id="legacy:" + str(host.pk),
        desired_action="present", desired_address=ADDRESS,
        record_id="legacy-record", applied_revision=1, status="synchronized")
    for scope in ("region-discovery", "123456789012/region-discovery",
                  "123456789012/us-east-1"):
        InventoryScan.objects.create(scope=scope, last_success=now)

    controller = root / "controller"
    config = dict(domain=DOMAIN, suffix="hosts." + DOMAIN, account_id=ACCOUNT,
                  state_directory=str(controller), auto_publish_enrolled=True)
    exclusive_json(controller / "configuration.json", config)
    save(controller / "controller.json", dns_cutover.legacy_binding(config))
    initialize_lock(controller)
    marker = "Zog network-register owner " + sha256(json.dumps(
        [ACCOUNT, ZONE, assignment.name, assignment.owner_id]).encode())
    record = dict(id="legacy-record", name=assignment.name, type="A", content=ADDRESS,
                  ttl=60, proxied=False, comment=marker)
    initialize_provider(root, record)
    save(controller / "network-register" / ("assignment-" + assignment.name + ".json"),
         dict(schema=1, account_id=ACCOUNT, domain=DOMAIN, zone_id=ZONE,
              name=assignment.name, owner_id=assignment.owner_id, record_id=record["id"],
              record=record, desired={k: v for k, v in record.items() if k != "id"},
              phase="present"))
    data = dict(schema=1, owner_user_id=owner.pk, credential_id=str(credential.pk),
                credential_revision=1, binding_id="binding", binding_revision=1,
                zone_id=ZONE, zone_name=DOMAIN, prefix="hosts." + DOMAIN,
                nameservers=["ns1.example.test", "ns2.example.test"], host_ids=[str(host.pk)])
    collector, rendezvous = SyntheticCollector(), Rendezvous()
    primary_factory = lambda _: PersistentProvider(root, "primary", rendezvous)
    reviewed = dns_cutover.review(config, data, collector=collector,
                                  provider_factory=primary_factory)
    dns_cutover.commit(config, reviewed["review_id"], collector=collector,
                       provider_factory=primary_factory)
    ledger_paths = {"primary": "controller/dns-ledger-" + reviewed["review_id"] + ".sqlite3"}
    for scope, prefix in (("additional", "extra"), ("additional-second", "second")):
        selected_data = dict(data, binding_id=scope, prefix=prefix + "." + DOMAIN, host_ids=[])
        ledger_name = scope + ".sqlite3"
        DnsDestination.objects.create(id=scope, selection=selected_data,
                                      ledger_path=ledger_name, enabled=True)
        selected = selection(selected_data, allow_empty=True)
        store = SqliteStateStore(controller / ledger_name, create=True)
        ledger = OperationLedger(store, dns_cutover.Authorization(
            RegistryEvidenceSource(selected, collector)))
        ledger.put_connection(selected.connection.owner_id, selected.connection, 0)
        ledger.put_binding(selected.connection.owner_id, selected.binding, 0)
        dns_destinations.configure(
            config, scope, host.pk, "reserve", actor_id=owner.pk, label="compiler",
            collector=collector,
            provider_factory=lambda _, scope=scope: PersistentProvider(root, scope, rendezvous))
        ledger_paths[scope] = "controller/" + ledger_name
    manifest = dict(
        schema=SCHEMA, purpose=PURPOSE, synthetic_fixture_only=True, root=str(root),
        fixture_id=str(uuid.uuid4()), created_at=now.isoformat(), config=config,
        review_id=reviewed["review_id"], host_id=str(host.pk), owner_id=owner.pk,
        credential_id=str(credential.pk), fingerprint=FINGERPRINT, ledger_paths=ledger_paths)
    exclusive_json(root / MANIFEST, manifest)
    connections.close_all()
    return manifest


@contextmanager
def readonly_database(path):
    db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)
    try:
        yield db
    finally:
        db.close()


def observe_fixture(root):
    manifest = guard_fixture(root)
    paths = [MANIFEST, "controller/controller.lock", "controller/controller-lock-identity.json",
             "controller/configuration.json", "controller/controller.json",
             "station/station-access.sqlite3", "provider.sqlite3"]
    files = {path: file_identity(root / path) for path in paths}
    ledgers = {}
    for scope, path in manifest["ledger_paths"].items():
        with readonly_database(root / path) as db:
            objects = [dict(kind=kind, key=key, value=json.loads(value))
                       for kind, key, value in db.execute(
                           "SELECT kind,key,value FROM objects ORDER BY kind,key")]
        ledgers[scope] = dict(
            path=path, identity=file_identity(root / path),
            records=[row["value"] for row in objects if row["kind"] == "record"],
            operations=[row["value"] for row in objects if row["kind"] == "operation"],
            content_sha256=sha256(encoded(objects)))
    receipts = {}
    for path in sorted((root / "receipts").glob("*.json")):
        raw = path.read_bytes()
        receipts[path.name] = dict(text=raw.decode("utf-8"), sha256=sha256(raw),
                                   size=len(raw), identity=file_identity(path), value=json.loads(raw))
    with readonly_database(root / "provider.sqlite3") as db:
        rows = {scope: [] for scope in SCOPES}
        for scope, body in db.execute("SELECT scope,body FROM records ORDER BY scope,id"):
            rows[scope].append(json.loads(body))
        reads, writes = [], []
        for row in db.execute("SELECT id,category,scope,method,pid,accepted,record_id,"
                              "idempotency_key,detail FROM events ORDER BY id"):
            event = dict(id=row[0], scope=row[2], method=row[3], pid=row[4],
                         accepted=bool(row[5]), record_id=row[6], idempotency_key=row[7],
                         detail=json.loads(row[8]))
            (reads if row[1] == "read" else writes).append(event)
    # Observe the application DB read-only; do not run migrations or hold its
    # SecurityGate while another worker is stopped at a rendezvous.
    with readonly_database(root / "station" / "station-access.sqlite3") as db:
        identity_status = db.execute(
            "SELECT status FROM host_registry_hostidentity WHERE fingerprint=?",
            (manifest["fingerprint"],)).fetchone()[0]
        credential_revision = db.execute(
            "SELECT revision FROM host_registry_providercredential WHERE id=?",
            (manifest["credential_id"].replace("-", ""),)).fetchone()[0]
    return dict(
        manifest=manifest, files=files,
        controller=json.loads((root / "controller" / "controller.json").read_text()),
        marker=json.loads((root / "controller" / "controller-lock-identity.json").read_text()),
        ledgers=ledgers, receipts=receipts,
        provider=dict(rows=rows, reads=reads, writes=writes),
        registry=dict(host_id=manifest["host_id"], identity_status=identity_status,
                      credential_revision=credential_revision))


def action_result(action, root, rendezvous):
    manifest = guard_fixture(root)
    configure_django(root)
    from django.db import connections
    from django.db.models import F
    from zog.station_access.host_registry import dns_cutover, dns_reconcile
    from zog.station_access.host_registry.identity import locked, revoke
    from zog.station_access.host_registry.models import ProviderCredential
    try:
        with synthetic_runtime(root, rendezvous):
            if action.startswith("worker-"):
                from zog.network_register.scheduled_worker import run_scheduled
                return run_scheduled(root / "receipts", inspect_only=action == "worker-inspect")
            if action == "manual":
                try:
                    counts = dns_reconcile.reconcile()
                except BlockingIOError:
                    return dict(status="busy", reason="controller-busy", counts={})
                return dict(status="succeeded", counts=counts)
            if action == "pause":
                return dns_cutover.pause(dns_reconcile.configuration())
            if action == "resume":
                return dns_cutover.resume(
                    dns_reconcile.configuration(), collector=SyntheticCollector(),
                    provider_factory=lambda _: PersistentProvider(root, "primary", rendezvous))
            if action == "revoke":
                revoke("synthetic-fixture", manifest["fingerprint"])
                return dict(status="revoked")
            if action == "rotate":
                with locked():
                    changed = ProviderCredential.objects.filter(
                        pk=manifest["credential_id"], revision=1).update(revision=F("revision") + 1)
                if changed != 1:
                    raise ValueError("Synthetic credential already changed")
                return dict(status="rotated", revision=2)
            raise ValueError("Unknown fixture action")
    finally:
        connections.close_all()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "observe", "worker-inspect", "worker-apply",
                                           "manual", "pause", "resume", "revoke", "rotate"))
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--hold-scope", choices=SCOPES)
    parser.add_argument("--hold-stage", choices=("list", "mutation"))
    parser.add_argument("--ready-fd", type=int)
    parser.add_argument("--release-fd", type=int)
    args = parser.parse_args(argv)
    hold = (args.hold_scope, args.hold_stage, args.ready_fd, args.release_fd)
    if any(value is not None for value in hold) and not all(value is not None for value in hold):
        parser.error("A rendezvous requires scope, stage, ready and release descriptors")
    if args.hold_scope is not None and args.action not in ("worker-inspect", "worker-apply", "manual"):
        parser.error("Only worker/manual actions may rendezvous")
    os.umask(0o077)
    prohibit_network()
    root = args.root.absolute()
    outcome = dict(schema=SCHEMA, action=args.action, pid=os.getpid())
    if args.action == "prepare":
        prepare_fixture(root)
        outcome.update(result=dict(status="prepared"), snapshot=observe_fixture(root))
    elif args.action == "observe":
        outcome.update(result=dict(status="observed"), snapshot=observe_fixture(root))
    else:
        rendezvous = Rendezvous(scope=args.hold_scope, stage=args.hold_stage,
                                ready_fd=args.ready_fd, release_fd=args.release_fd)
        outcome["result"] = action_result(args.action, root, rendezvous)
    if args.action != "observe":
        outcome["runtime_modules"] = loaded_runtime_modules()
    print(encoded(outcome).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
