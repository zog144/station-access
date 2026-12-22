# First graphical Workspace — source-only launch procedure (2026-12-22)

This is a reviewable execution procedure for the existing `zog-workspace-v1`
contract, not a new service or a native Host action. Use the Image-build PR57
post-XCB graphical descendant containing Xvnc, Mesa llvmpipe, Terminus, xterm
and i3. No new controller protocol, credentials, account, proxy, session manager
or runtime architecture is required by this procedure. Source inspection:
Box-control `73d64fb8b643e27667ac719080a37913c008b5dd`, Root-control
`846a76b4c9f281af47e89a92916631ccb02005a5`, Station-access
`287b2dd8972db1606ab4b7550c7a27ddf03de0c0`. Live installed versions are not implied.

## Prepare only after the required graphical outputs are available

The user approved Station-access authentication as the only user login for this
first Workspace, **RFB None exclusively at the controller-private Unix socket,
never TCP**. The ordinary authenticated Station-access/noVNC grant route is
mandatory. Root-control's per-desktop Xauthority remains mandatory and separate
from RFB security. No password file, `vncpasswd` operation or session wrapper.
Do not globally restrict the upstream allowed security types to None.

Confirm on the ordinary authorized Work pass (not during source preparation):

- Use the existing approved nonroot desktop user/group in the selected image and
  Host, also accessible by the already trusted VNC proxy. Confirm matching UID/GID
  and no unrelated/untrusted process with access to the endpoint or proxy credentials.
  Neither the compiler identity nor Station-access's persistent application identity
  is a desktop account. Do not create an account, loosen access, change proxy routing,
  or introduce a secret/mount mechanism to make this launch pass. If the existing
  proxy cannot reach the endpoint privately, stop for the owner to resolve it.
- Controller capability `zog-workspace-v1`; network selection `default` resolves to
  `host-shared`, which is not network isolation. The Station-access configured
  desktop name must be `vnc-workspace`. Confirm the existing proxy supports the
  controller-returned `unix_socket` target rather than a TCP fallback. The VNC
  grant is an expiring bearer credential; keep it out of logs and handoff files.
- The selected generation supplies `/usr/bin/Xvnc`, `/usr/bin/i3`,
  `/usr/bin/xterm`, `/usr/bin/glxgears`, `/usr/bin/xkbcomp`,
  `/usr/lib/dri/swrast_dri.so`, `/usr/lib/libGL.so.1`, the selected libLLVM,
  `/etc/i3/zog-workspace.conf`, `/usr/share/X11/app-defaults/XTerm`,
  indexed `/usr/share/fonts/X11/{misc,terminus}`, XKB at
  `/usr/share/xkeyboard-config-2`, and `/etc/turbovncserver-security.conf`
  with the active `no-remote-resize` directive. The server starts 1920x1080,
  depth 24, and viewer scaling does not change the virtual framebuffer.
  This is fixed viewer geometry, not a security restriction on every possible
  local X11 RandR operation. No display manager or separate X server.

Generate the three literal application declarations into a **new offline review
folder** (not a live Project):

```sh
python integration/graphical-workspace/prepare.py \
  --destination "$NEW_REVIEW_DIRECTORY" \
  --user "$APPROVED_DESKTOP_USER" --group "$APPROVED_DESKTOP_GROUP"
```

Resolve the approved existing account before using the generator. It does not
provision users, install definitions, verify UID/GID or touch live state. Review
its three outputs and submit through the existing administrator-controlled
Project application definition path (`$PROJECT/application/<name>/application.py`)
after native authorization. Do not overwrite any existing definitions blindly.
Exact argv (each item is a separate argument, no shell):

```
/usr/bin/Xvnc {workspace-display} -geometry 1920x1080 -depth 24 -auth {workspace-xauthority} -rfbunixpath {workspace-vnc-socket} -rfbunixmode 0600 -nolisten tcp -noreverse -securitytypes None
/usr/bin/i3 -c /etc/i3/zog-workspace.conf
/usr/bin/xterm -u8
```

Box-control substitutes the three complete tokens; Root-control creates
`/run/zog-workspace/Xauthority` (0600), `/run/zog-workspace/vnc.sock` (0600),
private 0700 host directories, and the shared per-Workspace X11 socket attachment.
Never construct host epoch paths or pass caller-supplied DISPLAY/XAUTHORITY.
The `-rfbunixpath` implementation skips TCP RFB listening; do not pass
`-rfbport -1` (unsupported by selected Xvnc). `-nolisten tcp` also disables
X11 TCP. The X11 cookie does not authenticate VNC. The endpoint's host path and
runtime identity come only from the existing controller response.

## Execute later using Station-access

Use an authenticated authorized Station-access browser session and its existing
Workspace UI (normal session/CSRF protection). These are the exact HTTP operations
if using the existing session-authenticated API instead of UI. The read-only
agent token is not an execution credential. All POSTs use the normal CSRF
mechanism, no new credential path. Never log grants, cookies or auth files.

1. Create or select a dedicated Workspace. `POST /api/workspaces/create/` with
   `{"name":"Graphical Workspace","network":"default"}`; retain the returned
   Workspace UUID W. Start it via `POST /api/workspaces/W/start/` (empty body or
   `{}`). Use existing readiness/reconciliation if the response is pending.
   Never manufacture a runtime ID or replace ambiguous retained intent.
2. Inspect readiness and exact desktop identity. The controller checks peer UID,
   cgroup/namespace, X11 cookie and an RFB banner; this is not a completed browser
   authentication test. Confirm the returned Unix endpoint, private directory and
   socket permissions, no TCP X11/RFB listeners, and trusted proxy access. Hold if
   any is wrong; do not fall back to publicly reachable RFB None.
3. `POST /api/workspaces/W/vnc-grant/` (empty body or `{}`), use the returned
   `novnc_url` in the authenticated viewer. Confirm actual framebuffer 1920x1080,
   input and reconnect using a fresh grant. An unauthorized user and a revoked or
   expired grant must not establish a new connection. An already-open connection
   is not proven revoked by grant expiry alone; stopping the desktop closes it.
4. Client launch is deliberately disabled by default. Only in the authorized
   acceptance pass, after desktop and authenticated-proxy acceptance, use the
   existing `STATION_ACCESS_WORKSPACE_LAUNCH_ENABLED` installation policy to permit
   client launches. Do not edit the default or bypass the gate. Broader product
   enablement remains subject to the existing two-Workspace acceptance checklist.
5. `GET /api/workspaces/W/applications/`: confirm i3 and xterm eligible and
   controller membership complete. `POST /api/workspaces/W/applications/launch/`
   with `{"application":"i3","action_id":"<new canonical lowercase UUID>"}`.
   Retain the action UUID and returned exact runtime ID. Once running, launch xterm
   the same way with `application: "xterm"` and a different new action UUID. If
   a reply is lost, retry the same action/identity or inspect the retained action;
   do not manufacture a new request. i3 is first so it manages the terminal.
6. In xterm verify normal/bold Terminus, UTF-8 and box drawing. Run
   `/usr/bin/glxgears -info` briefly; inspect GL_RENDERER for llvmpipe and verify
   the selected in-image GL/LLVM/DRI origins through ordinary Work evidence. Stop
   the diagnostic with Ctrl-C. A failure is evidence to inspect, not a reason
   to install a GPU driver or change the runtime architecture. No forced driver
   or extra application declaration is needed for this diagnostic.

## Terminate and confirm cleanup

1. Use `GET /api/workspaces/W/applications/` (authoritative membership). Stop xterm
   first, then i3 via `POST /api/workspaces/W/applications/R/stop/`, each body
   `{"confirmed_runtime_id":"R"}` using that exact runtime ID. Confirm `stopped`
   and no cleanup pending. Client exit never implies desktop stop. Resolve any
   pending launch with the existing `POST /api/workspaces/W/applications/launches/A/cancel/`
   body `{"confirmed_action_id":"A"}` using the exact action ID; if accepted,
   terminate the returned exact runtime. Pending/uncertain is not cancellation.
2. Check complete membership, no client, pending or cleanup ownership. Then
   `POST /api/workspaces/W/stop/` (empty body or `{}`). This records stopped intent,
   invalidates grants and requests exact desktop termination. If ambiguous, use
   existing `POST /api/workspaces/W/reconcile/`, retain original identities and
   hold for controller recovery; do not kill processes or delete runtime directories.
3. Verify terminal controller state, no cleanup pending or owned active resources,
   viewer disconnected, and previous grant cannot open new connection. Host-shared
   network remains; old resource epochs are deliberately retained for diagnostics
   by the controller. A closed noVNC tab is not termination. Workspace registration
   is retained for reuse; no direct state deletion or garbage-collection feature.

## Source tests

Run `PYTHONPATH=<exact Box-control source> python
integration/graphical-workspace/test_prepare.py` in a hosted source checkout.
This validates the declarations using the actual reviewed parser. It cannot
verify actual systemd launches, access controls, networking, RFB handshake or
rendering. The source procedure is prepared, not a live acceptance result.
