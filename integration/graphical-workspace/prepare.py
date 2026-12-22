#!/usr/bin/env python3
"""Prepare three reviewed Box-control application declarations (offline only)."""
import argparse
from pathlib import Path
import re


# Station-access authentication alone is approved ONLY for this private Unix
# endpoint. Never convert these tokens to shell text, a TCP listener, or a
# different proxy route. The controller supplies display, Xauthority and socket.
COMMANDS = {
    "vnc-workspace": ("desktop", (
        "/usr/bin/Xvnc", "{workspace-display}", "-geometry", "1920x1080",
        "-depth", "24", "-auth", "{workspace-xauthority}",
        "-rfbunixpath", "{workspace-vnc-socket}", "-rfbunixmode", "0600",
        "-nolisten", "tcp", "-noreverse", "-securitytypes", "None",
    )),
    "i3": ("client", ("/usr/bin/i3", "-c", "/etc/i3/zog-workspace.conf")),
    "xterm": ("client", ("/usr/bin/xterm", "-u8")),
}


def identity(value):
    if (not re.fullmatch(r"[a-z_][a-z0-9_-]*", value) or
            value in {"root", "certbot-build-owner", "certbot-build-worker"}):
        raise argparse.ArgumentTypeError("select the existing approved nonroot desktop account/group")
    return value


def prepare(destination, user, group):
    """Write a new review directory; no deployment, account or policy changes."""
    user, group = identity(user), identity(group)
    destination.mkdir(mode=0o755, parents=False, exist_ok=False)
    for name, (role, command) in COMMANDS.items():
        directory = destination / name
        directory.mkdir(mode=0o755)
        declaration = (
            '# Reviewed Workspace demonstration; controller supplies runtime binding.\n'
            'application(\n'
            f'    name={name!r},\n'
            f'    workspace_role={role!r},\n'
            '    start_policy="externally-controlled",\n'
            '    multiple_instances=True,\n'
            '    persistent=False,\n'
            '    programs=(program(\n'
            f'        name={name!r},\n'
            f'        command={command!r},\n'
            f'        user={user!r},\n'
            f'        group={group!r},\n'
            '    ),),\n'
            ')\n'
        )
        (directory / "application.py").write_text(declaration, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", required=True, type=Path,
                        help="new offline review directory; not a live Project")
    parser.add_argument("--user", required=True, type=identity)
    parser.add_argument("--group", required=True, type=identity)
    args = parser.parse_args()
    prepare(args.destination, args.user, args.group)


if __name__ == "__main__":
    main()
