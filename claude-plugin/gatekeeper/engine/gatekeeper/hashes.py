"""The lines a script needs on ``trusted_scripts``: itself and every project file it imports, sources or runs.

  python3 -m gatekeeper.hashes ~/bin/send-report.sh ...

Run it from the plugin's folder. It prints JSON to copy into the settings. Read each file before you do.
"""
import json
import os
import sys

from .programs import Hold, Scan


def hashes(script):
    """({path: sha256}, notes on files it could not work out)."""
    path = os.path.realpath(os.path.expanduser(script))
    scan = Scan(os.path.dirname(path))
    scan.vouch, scan.shared.listing = True, {}
    if not os.path.isfile(path):
        raise Hold("no such file")
    scan.listed(path)
    return scan.shared.listing, sorted(set(scan.shared.notes))


def main(argv):
    if not argv or argv[0].startswith("-"):
        print("usage: <script> ...", file=sys.stderr)
        return 2
    found = {}
    for script in argv:
        try:
            listed, notes = hashes(script)
        except Hold as hold:
            print(f"{script}: {hold}", file=sys.stderr)
            return 2
        found.update(listed)
        for note in notes:
            print(f"{script}: {note}; look for it yourself", file=sys.stderr)
    print(json.dumps(found, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
