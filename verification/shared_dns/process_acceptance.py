"""Installed-wheel, separate-process shared DNS acceptance on disposable state.

The orchestration is stdlib-only. Every application process uses the selected
isolated interpreter and a copied helper outside the implementation checkout.
Provider/authority observations are synthetic; no real DNS or service is used.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid


SCOPES = ("primary", "additional", "additional-second")
IDENTITY_FIELDS = ("device", "inode", "uid", "gid", "mode", "nlink")
TIMEOUT = 35

# Execute before preparing any fixture. Finding a version string is not evidence
# that the selected implementation was actually installed or imported.
RUNTIME_CHECK = r'''
import base64, hashlib, importlib.metadata as md, importlib.util, json, sys
from pathlib import Path
prefix = Path(sys.prefix).resolve()
if sys.prefix == sys.base_prefix:
    raise RuntimeError("a dedicated installed-wheel virtual environment is required")
modules = {
    "station-access": ("zog.station_access", "zog.station_access.host_registry.dns_controller_lock",
                       "zog.station_access.host_registry.dns_reconcile"),
    "network-register": ("zog.network_register", "zog.network_register.scheduled_worker"),
    "host-identify": ("zog.host_identify",),
}
result = {"python": sys.version, "prefix": str(prefix), "isolated": bool(sys.flags.isolated), "packages": {}}
if not result["isolated"]:
    raise RuntimeError("runtime must use isolated Python")
for name, imports in modules.items():
    matches = [d for d in md.distributions() if d.metadata["Name"].lower().replace("_", "-") == name]
    if len(matches) != 1:
        raise RuntimeError("ambiguous installed distribution: " + name)
    dist = matches[0]
    direct = json.loads(dist.read_text("direct_url.json") or "{}")
    wheel_hash = direct.get("archive_info", {}).get("hashes", {}).get("sha256")
    if direct.get("dir_info") or not isinstance(wheel_hash, str) or len(wheel_hash) != 64:
        raise RuntimeError("a noneditable wheel with a recorded SHA256 is required: " + name)
    count = 0
    for entry in dist.files or ():
        path = Path(dist.locate_file(entry)).resolve()
        if not path.is_relative_to(prefix) or not path.is_file():
            raise RuntimeError("installed file escaped selected runtime: " + str(entry))
        if entry.hash is None:
            if not str(entry).endswith(".dist-info/RECORD"):
                raise RuntimeError("unhashed installed file: " + str(entry))
        else:
            raw = path.read_bytes()
            digest = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
            if entry.hash.mode != "sha256" or entry.hash.value != digest or entry.size != len(raw):
                raise RuntimeError("installed RECORD mismatch: " + str(entry))
        count += 1
    if not count:
        raise RuntimeError("empty installed RECORD: " + name)
    origins = {}
    for module in imports:
        spec = importlib.util.find_spec(module)
        if spec is None or spec.origin is None:
            raise RuntimeError("missing installed module: " + module)
        path = Path(spec.origin).resolve()
        if not path.is_relative_to(prefix):
            raise RuntimeError("module resolved outside selected runtime: " + module)
        origins[module] = {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    result["packages"][name] = {
        "version": dist.version, "record_files": count, "wheel_sha256": wheel_hash,
        "record_sha256": hashlib.sha256(dist.read_text("RECORD").encode()).hexdigest(),
        "modules": origins,
    }
lock = result["packages"]["station-access"]["modules"]["zog.station_access.host_registry.dns_controller_lock"]
if lock["sha256"] != "8f7c83c1a5132c83ccb003fd49841fe3d52e45471294ed6b15fc0fa5dbeb2202":
    raise RuntimeError("installed controller lock differs from reviewed source")
print(json.dumps(result, sort_keys=True))
'''


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def clean_environment(work):
    # Do not forward cloud credentials, vault selection, user Python paths, or
    # deployment settings into the fixture. No shell is involved in children.
    return {
        "PATH": os.defpath,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TMPDIR": str(work),
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def parse_output(process, stdout, stderr, label):
    require(process.returncode == 0,
            f"{label} exited {process.returncode}: {stderr[-12000:]} {stdout[-4000:]}")
    try:
        result = json.loads(stdout)
    except ValueError as error:
        raise AssertionError(f"{label} did not return one JSON object: {stdout[-4000:]}") from error
    require(isinstance(result, dict), f"{label} returned invalid output")
    return result


def identity(value):
    return {key: value[key] for key in IDENTITY_FIELDS}


def preserved(before, after, *, allow_controller_publication=False):
    """Retain the original protected files, not interchangeable new files."""
    for name in before["files"]:
        require(name in after["files"], f"original file disappeared: {name}")
        if allow_controller_publication and name == "controller/controller.json":
            # Authorized pause/resume atomically replaces this mutable state
            # publication. The original writer lock/marker/ledgers do not move.
            for key in ("uid", "gid", "mode", "nlink"):
                require(before["files"][name][key] == after["files"][name][key],
                        f"controller publication changed protected metadata: {key}")
            continue
        require(identity(before["files"][name]) == identity(after["files"][name]),
                f"original file identity changed: {name}")
    for name in ("controller/controller.lock", "controller/controller-lock-identity.json",
                 "controller/configuration.json"):
        require(before["files"][name]["sha256"] == after["files"][name]["sha256"],
                f"protected original bytes changed: {name}")
    for scope in SCOPES:
        require(identity(before["ledgers"][scope]["identity"]) ==
                identity(after["ledgers"][scope]["identity"]),
                f"original ledger identity changed: {scope}")


def unchanged_ledgers(before, after):
    for scope in SCOPES:
        require(before["ledgers"][scope]["content_sha256"] ==
                after["ledgers"][scope]["content_sha256"],
                f"non-mutating invocation changed ledger content: {scope}")


def mutation_counts(snapshot):
    counts = Counter(event["scope"] for event in snapshot["provider"]["writes"])
    return [counts[scope] for scope in SCOPES]


def no_provider_io(snapshot, pid):
    events = snapshot["provider"]["reads"] + snapshot["provider"]["writes"]
    require(not any(event["pid"] == pid for event in events),
            "refused contender reached provider I/O")


def receipt_permissions(snapshot):
    for name, entry in snapshot["receipts"].items():
        require(entry["identity"]["mode"] == 0o600, f"unsafe receipt permissions: {name}")
        require(entry["identity"]["nlink"] == 1, f"unsafe receipt link count: {name}")
        require(entry["identity"]["uid"] == os.geteuid(), f"foreign receipt owner: {name}")


def worker_receipts(snapshot, result, mode):
    """A returned status is insufficient without its durable, matching pair."""
    require(set(result) == {"schema", "run_id", "mode", "started_at", "completed_at",
                            "status", "reason", "counts"}, "unexpected result receipt fields")
    require(result["schema"] == 1 and result["mode"] == mode, "wrong receipt schema/mode")
    run_id = result["run_id"]
    require(str(uuid.UUID(run_id)) == run_id, "noncanonical worker invocation identity")
    start_name, result_name = run_id + ".started.json", run_id + ".result.json"
    require(start_name in snapshot["receipts"] and result_name in snapshot["receipts"],
            "completed worker did not retain both invocation receipts")
    started = snapshot["receipts"][start_name]["value"]
    require(set(started) == {"schema", "run_id", "mode", "started_at", "status"},
            "unexpected started receipt fields")
    require(started == {"schema": 1, "run_id": run_id, "mode": mode,
                        "started_at": result["started_at"], "status": "started"},
            "started receipt does not bind the completed invocation")
    require(snapshot["receipts"][result_name]["value"] == result,
            "durable result differs from returned worker outcome")


def evidence(snapshot):
    """Compact selected evidence, with full fixture state kept only on failure."""
    return {
        "fixture_id": snapshot["manifest"]["fixture_id"],
        "lock": snapshot["files"]["controller/controller.lock"],
        "marker": snapshot["files"]["controller/controller-lock-identity.json"],
        "ledger_identities": {s: identity(snapshot["ledgers"][s]["identity"]) for s in SCOPES},
        "provider_mutation_counts": dict(zip(SCOPES, mutation_counts(snapshot))),
        "provider_write_events": snapshot["provider"]["writes"],
        "receipts": {name: {"sha256": v["sha256"], "value": v["value"]}
                     for name, v in snapshot["receipts"].items()},
    }


class Harness:
    def __init__(self, python, helper, work):
        self.python = str(python)
        self.helper = helper
        self.work = work
        self.env = clean_environment(work)
        self.children = set()
        self.runtime_modules = {}

    def start(self, action, root, *, pass_fds=(), extra=()):
        command = [self.python, "-I", "-B", str(self.helper), action, "--root", str(root), *extra]
        child = subprocess.Popen(command, cwd=self.work, env=self.env, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                 pass_fds=pass_fds, start_new_session=True)
        self.children.add(child)
        return child

    def finish(self, child, label):
        try:
            stdout, stderr = child.communicate(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            child.kill()
            stdout, stderr = child.communicate(timeout=5)
            raise AssertionError(f"{label} timed out: {stderr[-4000:]}")
        finally:
            self.children.discard(child)
        output = parse_output(child, stdout, stderr, label)
        require(output.get("pid") == child.pid, f"{label} reported wrong process identity")
        require(output.get("schema") == 1 and output.get("action") == label,
                f"{label} reported wrong fixture action/schema")
        if label != "observe":
            self.check_loaded_modules(output.get("runtime_modules", {}), label)
        return output

    def check_loaded_modules(self, observed, label):
        required = {"zog.station_access", "zog.network_register",
                    "zog.station_access.host_registry.dns_reconcile"}
        # Revocation/credential setup actions use the application's identity
        # transaction, not the controller writer lock; do not import it merely
        # to manufacture evidence. Every actual controller/worker action uses it.
        if label not in ("revoke", "rotate"):
            required.add("zog.station_access.host_registry.dns_controller_lock")
        if label.startswith("worker-"):
            required.add("zog.network_register.scheduled_worker")
        require(required <= observed.keys(), f"{label} did not attest its loaded implementation")
        for name, value in observed.items():
            require(self.runtime_modules.get(name) == value,
                    f"{label} loaded an unexpected implementation: {name}")

    def run(self, action, root):
        return self.finish(self.start(action, root), action)

    def prepare(self, name):
        root = self.work / name
        before = self.run("prepare", root)["snapshot"]
        require(mutation_counts(before) == [0, 0, 0], "fixture setup mutated fake provider")
        return root, before

    def observe(self, root):
        return self.run("observe", root)["snapshot"]

    def hold(self, action, root, stage):
        ready_r, ready_w = os.pipe()
        release_r, release_w = os.pipe()
        child = self.start(action, root, pass_fds=(ready_w, release_r), extra=(
            "--hold-scope", "additional-second" if stage == "list" else "additional",
            "--hold-stage", stage, "--ready-fd", str(ready_w), "--release-fd", str(release_r)))
        os.close(ready_w)
        os.close(release_r)
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(ready_r, selectors.EVENT_READ)
                require(bool(selector.select(TIMEOUT)), "holder did not reach rendezvous")
                data = os.read(ready_r, 4096)
            require(data.endswith(b"\n"), "holder closed rendezvous without complete evidence")
            message = json.loads(data)
            require(message["pid"] == child.pid and message["stage"] == stage,
                    "holder rendezvous identity mismatch")
            self.check_loaded_modules(message.get("runtime_modules", {}), action)
            require(child.poll() is None, "holder exited before contention/fault injection")
            return child, release_w, message
        except BaseException:
            os.close(release_w)
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=5)
            self.children.discard(child)
            raise
        finally:
            os.close(ready_r)

    def cleanup(self):
        for child in self.children:
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=5)
        self.children.clear()


def inspect_case(h):
    root, before = h.prepare("inspect")
    run = h.run("worker-inspect", root)
    after = h.observe(root)
    require(run["result"]["status"] == "succeeded", "inspect did not succeed")
    require(run["result"]["counts"] == {"candidate": 3}, "inspect missed a destination")
    require(mutation_counts(after) == [0, 0, 0], "inspection mutated fake provider")
    unchanged_ledgers(before, after)
    preserved(before, after)
    worker_receipts(after, run["result"], "inspect")
    receipt_permissions(after)
    return {"worker_pid": run["pid"], "result": run["result"], **evidence(after)}


def contention_case(h, *, manual_owner):
    root, before = h.prepare("manual-owner" if manual_owner else "scheduled-owner")
    owner_action, contender_action = (("manual", "worker-inspect") if manual_owner
                                       else ("worker-inspect", "manual"))
    holder, release, ready = h.hold(owner_action, root, "list")
    try:
        held = h.observe(root)
        contender = h.run(contender_action, root)
        require(contender["pid"] != holder.pid, "contention reused the holder process")
        require(contender["result"]["status"] == "busy", "competing process was admitted")
        require(contender["result"]["reason"] == "controller-busy", "unexpected contender refusal")
        blocked = h.observe(root)
        no_provider_io(blocked, contender["pid"])
        unchanged_ledgers(held, blocked)
        require(held["provider"] == blocked["provider"], "contender changed provider state")
        if manual_owner:
            worker_receipts(blocked, contender["result"], "inspect")
        preserved(before, blocked)
        os.write(release, b"1")
    finally:
        os.close(release)
    holder_result = h.finish(holder, owner_action)
    require(holder_result["result"]["status"] == "succeeded", "original holder did not finish")
    after = h.observe(root)
    require(mutation_counts(after) == ([1, 1, 1] if manual_owner else [0, 0, 0]),
            "unexpected provider dispatch count after contention")
    if not manual_owner:
        unchanged_ledgers(before, after)
        worker_receipts(after, holder_result["result"], "inspect")
    preserved(before, after)
    receipt_permissions(after)
    return {"holder_pid": holder.pid, "contender_pid": contender["pid"], "rendezvous": ready,
            "contender_result": contender["result"], "holder_result": holder_result["result"],
            **evidence(after)}


def crash_case(h):
    root, before = h.prepare("kill-recovery")
    holder, release, ready = h.hold("worker-apply", root, "mutation")
    try:
        committed = h.observe(root)
        require(mutation_counts(committed) == [1, 1, 0], "wrong committed crash boundary")
        operations = committed["ledgers"]["additional"]["operations"]
        require(len(operations) == 1 and operations[0]["state"] == "dispatching",
                "crash checkpoint did not retain dispatching operation")
        operation_id = operations[0]["request_id"]
        starts = {k: v for k, v in committed["receipts"].items() if k.endswith(".started.json")}
        require(len(starts) == 1 and len(committed["receipts"]) == 1,
                "crash checkpoint had an unexpected result receipt")
        original_name, original = next(iter(starts.items()))
        holder.kill()  # SIGKILL bypasses Python finally/context-manager cleanup.
        stdout, stderr = holder.communicate(timeout=5)
        h.children.discard(holder)
        require(holder.returncode == -signal.SIGKILL, "worker did not terminate by SIGKILL")
    finally:
        os.close(release)
    killed = h.observe(root)
    unchanged_ledgers(committed, killed)
    require(committed["provider"] == killed["provider"], "termination changed provider evidence")
    require(killed["receipts"][original_name]["text"] == original["text"],
            "termination rewrote original started receipt")
    require(identity(killed["receipts"][original_name]["identity"]) == identity(original["identity"]),
            "termination replaced original started receipt identity")
    recovered = h.run("worker-apply", root)
    require(recovered["pid"] != holder.pid, "recovery did not use a fresh process")
    require(recovered["result"]["status"] == "succeeded", "fresh-process recovery did not succeed")
    after = h.observe(root)
    require(mutation_counts(after) == [1, 1, 1], "recovery dispatched a duplicate provider mutation")
    operations = after["ledgers"]["additional"]["operations"]
    require(len(operations) == 1 and operations[0]["request_id"] == operation_id
            and operations[0]["state"] == "succeeded", "recovery replaced/lost original operation")
    require(any(e["pid"] == recovered["pid"] and e["scope"] == "additional"
                and e["method"] == "list_records" for e in after["provider"]["reads"]),
            "recovery did not read back interrupted provider state")
    require(after["receipts"][original_name]["text"] == original["text"],
            "recovery rewrote original started receipt")
    require(identity(after["receipts"][original_name]["identity"]) == identity(original["identity"]),
            "recovery replaced original started receipt identity")
    missing_result = original_name.replace(".started.json", ".result.json")
    require(missing_result not in after["receipts"], "recovery fabricated an old result receipt")
    require(len(after["receipts"]) == 3, "recovery did not retain one start and one new receipt pair")
    worker_receipts(after, recovered["result"], "apply")
    retry = h.run("worker-apply", root)
    final = h.observe(root)
    require(retry["result"]["status"] == "succeeded", "completed repeat did not succeed")
    require(mutation_counts(final) == [1, 1, 1], "completed repeat redispatched provider mutation")
    require(final["ledgers"]["additional"]["operations"] == operations,
            "completed repeat changed interrupted operation identity/outcome")
    require(final["receipts"][original_name]["text"] == original["text"]
            and identity(final["receipts"][original_name]["identity"]) == identity(original["identity"])
            and missing_result not in final["receipts"], "completed repeat changed original crash evidence")
    worker_receipts(final, retry["result"], "apply")
    preserved(before, final)
    receipt_permissions(final)
    return {"killed_pid": holder.pid, "signal": "SIGKILL", "recovery_pid": recovered["pid"],
            "retry_pid": retry["pid"], "rendezvous": ready, "operation_id": operation_id,
            "original_started_sha256": original["sha256"], "old_result_absent": True,
            "counts_after_kill": mutation_counts(killed), "counts_after_recovery": mutation_counts(after),
            **evidence(final)}


def refusal_case(h, kind):
    root, before = h.prepare(kind)
    h.run(kind, root)
    admitted = h.observe(root)
    results = [h.run(action, root) for action in ("worker-inspect", "worker-apply")]
    after = h.observe(root)
    expected = ("paused",) if kind == "pause" else ("blocked", "attention")
    require(all(run["result"]["status"] in expected for run in results),
            f"{kind} did not refuse both worker modes")
    require(mutation_counts(after) == [0, 0, 0], f"{kind} allowed a provider write")
    unchanged_ledgers(admitted, after)
    preserved(before, after, allow_controller_publication=kind == "pause")
    for run, mode in zip(results, ("inspect", "apply")):
        worker_receipts(after, run["result"], mode)
    if kind == "pause":
        require(after["controller"]["writer"] == "paused", "controller did not enter paused state")
        require(after["controller"]["review_id"] == before["controller"]["review_id"]
                and after["controller"]["stage"] == before["controller"]["stage"],
                "pause replaced the selected controller review/stage")
        h.run("resume", root)
        resumed = h.run("worker-inspect", root)
        require(resumed["result"]["status"] == "succeeded", "resumed inspect did not succeed")
        after = h.observe(root)
        require(mutation_counts(after) == [0, 0, 0], "resumed inspect mutated provider")
        unchanged_ledgers(admitted, after)
        preserved(before, after, allow_controller_publication=True)
        require(after["controller"]["writer"] == "shared", "controller did not resume shared mode")
        require(after["controller"]["review_id"] == before["controller"]["review_id"]
                and after["controller"]["stage"] == before["controller"]["stage"],
                "resume replaced the selected controller review/stage")
        worker_receipts(after, resumed["result"], "inspect")
        results.append(resumed)
    receipt_permissions(after)
    return {"processes": [{"pid": r["pid"], "result": r["result"]} for r in results],
            **evidence(after)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", required=True, type=Path, help="clean noneditable-wheel venv Python")
    parser.add_argument("--output", required=True, type=Path, help="JSON evidence outside checkout")
    args = parser.parse_args(argv)
    checkout = Path(__file__).resolve().parents[2]
    output = args.output.absolute()
    require(not output.resolve().is_relative_to(checkout), "evidence must be outside source checkout")
    require(not output.exists(), "refusing to overwrite previous acceptance evidence")
    python = args.python.absolute()  # Preserve venv symlink spelling, not its base interpreter target.
    require(python.is_file(), "selected Python executable does not exist")
    output.parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="zog-dns-process-acceptance-"))
    helper_source = Path(__file__).with_name("process_fixture.py")
    helper = work / "process_fixture.py"
    shutil.copyfile(helper_source, helper)
    h = Harness(python, helper, work)
    report = {"schema": 1, "status": "running", "scope": "installed-wheel-disposable-processes",
              "created_at": datetime.now(timezone.utc).isoformat(), "native_accepted": False,
              "real_provider_writes": 0, "cases": [],
              "harness_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "fixture_sha256": hashlib.sha256(helper.read_bytes()).hexdigest()}
    success = False
    try:
        runtime = subprocess.run([str(python), "-I", "-B", "-c", RUNTIME_CHECK], cwd=work,
                                 env=h.env, stdin=subprocess.DEVNULL, capture_output=True,
                                 text=True, timeout=TIMEOUT)
        report["runtime"] = parse_output(runtime, runtime.stdout, runtime.stderr, "runtime verification")
        h.runtime_modules = {name: value for package in report["runtime"]["packages"].values()
                             for name, value in package["modules"].items()}
        cases = [
            ("inspect-all-destinations", lambda: inspect_case(h)),
            ("scheduled-owner-manual-contender", lambda: contention_case(h, manual_owner=False)),
            ("manual-owner-scheduled-contender", lambda: contention_case(h, manual_owner=True)),
            ("sigkill-recovery-idempotence", lambda: crash_case(h)),
            ("pause-resume", lambda: refusal_case(h, "pause")),
            ("revoked-host", lambda: refusal_case(h, "revoke")),
            ("rotated-credential", lambda: refusal_case(h, "rotate")),
        ]
        for name, run in cases:
            started = time.monotonic()
            entry = {"name": name, "status": "running"}
            report["cases"].append(entry)
            entry["evidence"] = run()
            entry.update(status="passed", seconds=round(time.monotonic() - started, 3))
            print(f"PASS {name}", flush=True)
        report["status"] = "passed"
        success = True
    except Exception as error:
        report.update(status="failed", error=f"{type(error).__name__}: {error}",
                      diagnostic_directory=str(work))
        if report["cases"] and report["cases"][-1]["status"] == "running":
            report["cases"][-1]["status"] = "failed"
        print(report["error"], file=sys.stderr, flush=True)
    finally:
        h.cleanup()
        report["completed_at"] = datetime.now(timezone.utc).isoformat()
        with output.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2, sort_keys=True, allow_nan=False)
            stream.write("\n")
        if success:
            shutil.rmtree(work)
    print(f"{report['status'].upper()} report={output}", flush=True)
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
