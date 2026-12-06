# In-place managed admission configuration

Existing Command Center only. This command consumes an independently approved
authority UUID, control-signer fingerprint, registry ID, HTTPS origin, and an
already-approved Host UUID/fingerprint. It never generates keys, enrolls or
approves Hosts, initializes the database, or creates managed history.

Run as the station service account using its actual deployed interpreter,
settings and database, with configuration and registry writers quiesced. Use
the existing dedicated Ed25519 control signer (0600 in its service-owned 0700
directory), not a Host identity, archive issuer or release signer. The
operator must verify its provenance independently; a fingerprint calculated
from an unknown candidate is not approval. If no approved key exists, stop:
first-time provisioning requires a distinct explicit operator decision.

Prepare a new dedicated environment fragment in an existing service-owned
0700 directory (no secrets other than the signer path; no key bytes):

```sh
python manage.py configure_managed_admission \
  --host-id "$APPROVED_HOST_UUID" --host-fingerprint "$APPROVED_HOST_FINGERPRINT" \
  --authority-id "$APPROVED_AUTHORITY_UUID" --registry-id "$APPROVED_REGISTRY" \
  --expected-origin "$APPROVED_HTTPS_ORIGIN" --expected-key-id "$APPROVED_CONTROL_KEY_ID" \
  --signing-key-file "$EXISTING_CONTROL_KEY_PATH" --output "$PROTECTED_ENV_FILE"
```

The command verifies the existing Host and signer, refuses conflicts with
current settings and retained managed history, and exclusively publishes a
0600 fragment. Identical reruns verify the same bytes without replacing the
inode or altering records. Existing different files are never overwritten.
It reports nonsecret identities only. No service is changed or restarted.

Work verifies the fragment and connects it through the existing supported
service environment mechanism (e.g. the actual systemd EnvironmentFile).
Inspect all effective environment sources for conflicts, preserve predecessor
configuration and confirm exact loaded origin, authority UUID, registry and
signer fingerprint under the service account. Only after explicit approval
restart/reload the selected station service; on failure retain the prior
configuration. Do not reinitialize or reenroll. New paired pins enforce signer
and registry in the managed handlers; existing unpinned deployments keep their
historical behavior pending separately reviewed migration.

For the consumer, independently verify and install the managed-station
binding on the intended Host/installation/STATE as described in the
host-discover approved-managed HTTPS handoff. The first valid signed request
creates the existing ManagedAdmission row for that Host; verify matched
epoch/checkpoint and heartbeat, then rerun the command without DB changes.
A later certificate assignment pin/export is separate. No certificate
assignment, credential transport, DNS mutation or remote control is enabled
by this command. No existing history should be deleted or reset.

## Combined package and serving-process evidence

Do not install standalone PR27: the selected integration descends from PR29
(the DNS candidate, which retains PR26 runtime bytes). Compare the complete
actual installed runtime and predecessor before selection. Keep the existing
controller lock inode, adoption receipt, ledgers, frontend and service
configuration. Do not rebootstrap, adopt or reset.

After independent source/deployment review and authorized full restart, set
`STATION_ACCESS_MANAGED_SETTINGS_REPORT=1` through the reviewed service
environment. The WSGI entry and station CLI/Waitress path emit bounded JSON
to local stderr at application creation and at the first request in each PID.
A preloading master emits startup; forked workers emit independently on their
first request after worker initialization. There is no new HTTP endpoint,
debugger, secret dump or authentication bypass. The report reads the actual
loaded Django settings and protected signer, not just exec environment.
The report is opt-in, Linux-specific and observational, not an authorization
gate. Missing/invalid report is HOLD for rollout. Module disk hashes are
corroboration, not memory attestation. No request body or key path is emitted.

Work keeps managed traffic fenced; use an existing harmless loopback GET
(no signed admission or nonce) to reach every serving worker. Match the
`STATION_MANAGED_SETTINGS` journal record to actual service cgroup PID,
start ticks, boot ID, InvocationID, UID/GID, interpreter and listener.
Compare actual public origin, authority, registry, expected and observed
signer fingerprint, admission enabled/status pinned, loaded module origins
and disk hashes, STATE/DB device and inode against independent approved
values and measured runtime. Require startup evidence for any preloading
master, first-request evidence for every worker, including replacements;
if a worker cannot be reached, or settings can change after the read, HOLD.
Inspect wrappers/preload/raw_env and no later override; process report is
point-in-time, not continuous monitoring. Alternate WSGI entry or ASGI not
covered by this hook: use reviewed integration, not unreviewed injection.
Compare full original source selection and rollback, keep managed ingress
fenced on mismatch, restore exact predecessor only under approved procedure
without erasing accepted history. Verify actual signed session/heartbeat
after separate owner authorization. No provider mutation or other service
activation is authorized by evidence collection.
