# Installed-package shared DNS process acceptance

This disposable Linux fixture exercises the actual scheduled worker and manual
controller paths from installed wheels. It supplies persistent synthetic provider
records and authority observations, while retaining the production Django models,
controller configuration reader, writer lock, evidence checks, SQLite ledgers and
worker receipt implementation.

The maintained sources are
[`process_acceptance.py`](../../verification/shared_dns/process_acceptance.py)
and [`process_fixture.py`](../../verification/shared_dns/process_fixture.py).
The [shared-worker workflow](../../.github/workflows/shared-dns-worker.yml) builds
the packages, creates a clean runtime and executes the fixture. This document
describes its contract; a particular successful run must be identified by its
exact source commit and CI result.

## Selected source and package boundary

The fixture extends the integrated controller candidate originating at
station-access `8760d93a24276d5e5f3d5b0b780757932ee6835b`. CI uses the current
station-access candidate commit together with these immutable companion inputs:

| Companion | Source commit |
| --- | --- |
| network-register | `8c1d2d8c9bceee6c9622a3764784a6323e0ab5ac` |
| host-identify | `1a5eac0b255c995022db6a3a4c0051efffa748cc` |

These are fixture selections. They do not update `public-companion-pins.json`
or select a deployed station runtime.

The process driver and fixture are retained unchanged from station-access
`56e36a5ef2ceff612c40d45e1773a4aeac0444ab` (PR #28). This integrated selection
uses the corrected worker from network-register PR #4 and runs the pending-state
regressions and process scenarios in the same verified installed environment.

The existing editable-checkout tests remain a separate source check. For the new
process fixture, CI builds all three wheels from tracked source exported into
temporary directories outside the checkouts. It installs the wheels with
`--no-deps --no-compile` into a fresh virtual environment after installing the
exact third-party versions in `requirements-security-tested.txt` and
`dnspython==2.8.0`. Build tooling is `build==1.3.0`, `setuptools==80.9.0` and
`wheel==0.45.1`.

The fixture runtime contains the companions used by this DNS path. It is not a
complete portal deployment: unrelated optional application surfaces and their
companions are not exercised. Django migrations run against a new on-disk database
without loading unrelated URL checks.

Behavioral children use the selected virtual environment's interpreter with
`-I -B`, an external working directory and a copied fixture helper. A clean-runtime
preflight verifies installed distribution RECORD entries and rejects editable
installations. Every application child then reports the paths and hashes of its
actually loaded implementation modules; the driver checks them against that
verified installation. The held or killed worker reports the same evidence at
its rendezvous. The parent driver uses the Python
standard library and never supplies an implementation checkout as an import root.
This prevents an editable source installation from hiding missing wheel files.

## Disposable persistent state

Each scenario creates a new directory, owned by the invoking user, with mode
`0700`. Setup uses committed Django rows and the actual controller setup APIs;
it does not import source-test `TestCase` fixtures or depend on an uncommitted
test transaction. The synthetic initial legacy record and its cutover exist only
to prepare the disposable controller. This is not a procedure for reconstructing
a real station's missing history.

The fake provider uses a separate persistent SQLite database. Each mutation and
its event are committed before any selected interruption point. Read and write
events identify the calling process. Duplicate mutation attempts remain visible;
the fake does not silently turn repeated creates into successful no-ops.

The controller owns its original lock, marker and ledgers throughout a scenario.
The fixture records their identities before and after contention or recovery.
Pause/resume may atomically replace the mutable `controller.json` publication;
the fixture checks its protected metadata, retained review and stage, and expected
writer transition while preserving the original lock, marker and ledgers.
Where writes are forbidden, it compares semantic record and operation rows;
whole-file SQLite byte equality is not used as a substitute for those checks.

## Acceptance assertions

| Scenario | Required observation |
| --- | --- |
| Scheduled inspection holds the lock; a manual process competes | The manual process is refused before provider I/O; inspection performs no provider mutation. |
| Manual reconciliation holds the lock; a scheduled process competes | The scheduled invocation produces its real sanitized busy receipt and performs no provider I/O. |
| Lock holder reaches the last additional destination | The same outer controller lock excludes the competing process across the full primary and additional-destination cycle. |
| Worker is killed after the first additional provider mutation commits | The provider change survives, the original operation remains incomplete, and the original started receipt has no result. |
| A fresh interpreter resumes the interrupted operation | Readback completes the original operation without another write to that destination; the remaining destination completes once. |
| A completed invocation is repeated | No duplicate provider mutation is added. |
| Controller is paused, then resumed | Both worker modes return paused without mutation; resumed inspection succeeds without changing ledger content. |
| Host identity is revoked or credential revision is rotated | Inspection and apply refuse the stale selection without provider mutation or ledger-content changes. |

Contention uses pipe rendezvous with finite timeouts. The parent starts the
contender only after the holder reports that it reached the selected provider
boundary with the real controller lock held. The interruption case uses an actual
process termination, so normal Python context-manager cleanup cannot manufacture
the expected recovery state.

The three-scope interrupted-apply case expects mutation counts of `1, 1, 0`
after termination, `1, 1, 1` after fresh-process recovery, and `1, 1, 1` after a
completed repeat. The original unmatched started receipt must remain unchanged;
recovery has a distinct invocation receipt and cannot fabricate a result for the
terminated invocation.

Each completed worker invocation must retain its real receipt with mode `0600`,
one link and the invoking user's ownership. Its required started/result pair must
bind the same invocation, mode and start time, and the durable result must equal
the returned outcome. Original crash-receipt bytes and filesystem identity must
survive both recovery and the completed repeat. The report records process identities,
installed package and module hashes, original lock/marker and ledger identities,
provider mutation events, and selected receipt contents and digests.

## Running the fixture

Use a Linux runtime containing the three selected noneditable wheels and the
tested third-party closure. The workflow is the complete reproducible build and
installation recipe. With an equivalent runtime prepared, run:

```sh
python verification/shared_dns/process_acceptance.py \
  --python /absolute/path/clean-runtime/bin/python \
  --output /absolute/path/evidence/process-acceptance.json
```

Keep the evidence directory outside the source checkout. The driver owns its
temporary disposable state. It must never be pointed at a retained station's
controller, database, lock or credential state.

CI retains the process report and a package-input manifest containing the selected
source commits, wheel SHA-256 digests and exact third-party download digests, along
with the companion wheels. The existing station wheel artifact keeps its original
layout and full wheel RECORD/source comparison. Failure evidence is uploaded when
available; an artifact by itself is not a passing result.

## Interpretation and native follow-on

A successful run establishes the tested installed-package behavior on the hosted
Linux process/filesystem environment, using synthetic provider and authority
boundaries. It does not establish a retained station's selected installed bytes,
vault credential access, service UID/GID, systemd timer, boot/reboot behavior,
real DNS delegation or provider mutation.

The native follow-on remains
[station-access #24](https://github.com/zog144/station-access/issues/24) and
[network-register #3](https://github.com/zog144/network-register/issues/3).
That work must read back the actual selected package and original controller
identities, preserve the populated controller and its original adoption evidence,
and use its own authorized installation and inspection window. Do not bootstrap
or adopt a populated retained controller again, replace its lock, copy only one
Python module into a deployment, or enable the quarantined legacy timer based on
this fixture's result.
