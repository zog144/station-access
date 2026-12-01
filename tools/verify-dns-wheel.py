"""Verify the full wheel RECORD and compare packaged module bytes to checkout."""
import base64
import csv
import hashlib
import io
import json
import subprocess
import sys
import zipfile
from pathlib import Path, PurePosixPath

root = Path(sys.argv[1])
wheel, = root.glob("*.whl")
digest = lambda raw: hashlib.sha256(raw).hexdigest()
with zipfile.ZipFile(wheel) as z:
    names = [n for n in z.namelist() if not n.endswith("/")]
    assert len(names) == len(set(names))
    assert all(not PurePosixPath(n).is_absolute() and ".." not in PurePosixPath(n).parts for n in names)
    record, = [n for n in names if n.endswith(".dist-info/RECORD")]
    raw_record = z.read(record)
    rows = list(csv.reader(io.StringIO(raw_record.decode())))
    assert len(rows) == len(names) and {r[0] for r in rows} == set(names)
    packaged = {}
    for name, h, size in rows:
        if name == record:
            assert h == size == ""
            continue
        raw = z.read(name)
        assert h == "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("="), name
        assert size == str(len(raw)), name
        if name.startswith("zog/station_access/"):
            source = Path("src") / name
            assert source.is_file() and source.read_bytes() == raw, name
            packaged[name] = digest(raw)
    expected = {p.relative_to("src").as_posix() for p in Path("src/zog/station_access").rglob("*.py")}
    assert expected <= packaged.keys(), sorted(expected - packaged.keys())
    lock = "zog/station_access/host_registry/dns_controller_lock.py"
    assert packaged[lock] == "8f7c83c1a5132c83ccb003fd49841fe3d52e45471294ed6b15fc0fa5dbeb2202"
(root / "RECORD").write_bytes(raw_record)
report = {"schema": 1, "source_commit": subprocess.check_output(["git","rev-parse","HEAD"], text=True).strip(),
          "wheel": wheel.name, "wheel_sha256": digest(wheel.read_bytes()), "record_path": record,
          "record_sha256": digest(raw_record), "record_rows": len(rows), "packaged_source_sha256": packaged,
          "scope": "CI source wheel evidence only; not native or deployment authorization"}
(root / "wheel-evidence.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
print("WHEEL_RECORD_PASS", report["source_commit"], report["wheel"], report["wheel_sha256"], report["record_sha256"], len(rows))
