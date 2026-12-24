"""Unpack the anchor verdict a run of .github/workflows/anchor-verdict.yml printed in its log.

    gh api repos/Korentsvit/fundingmachine-verify/actions/jobs/JOB/logs | python tools/read_verdict_log.py OUT

Writes OUT/<YYYY-MM-DDTHHMMZ>/, the directory the run made, only if the printed bytes have the SHA-256 the run printed
beside them, the archive holds nothing outside that directory, and OUT does not hold it yet.
"""

from __future__ import annotations

import base64
import hashlib
import io
import re
import sys
import tarfile
from pathlib import Path, PurePosixPath

BEGIN = re.compile(r"^(?:\S+Z )?BEGIN VERDICT (\d{4}-\d{2}-\d{2}T\d{4}Z) ([0-9a-f]{64})$")


def read(log: str) -> tuple[str, bytes]:
    """The verdict's name and its archive."""
    name = digest = None
    body: list[str] = []
    for line in log.splitlines():
        if m := BEGIN.match(line):
            name, digest, body = m.group(1), m.group(2), []
        elif name and line.endswith("END VERDICT"):
            data = base64.b64decode("".join(body), validate=True)
            if hashlib.sha256(data).hexdigest() != digest:
                raise SystemExit("the printed archive does not have the SHA-256 printed beside it")
            return name, data
        elif name:
            body.append(re.sub(r"^\S+Z ", "", line))
    raise SystemExit("the log holds no whole verdict")


def unpack(name: str, data: bytes, out: Path) -> Path:
    if (out / name).exists():
        raise SystemExit(f"{out / name} exists already")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        members = tar.getmembers()
        for m in members:
            parts = PurePosixPath(m.name).parts
            if not (m.isfile() or m.isdir()) or not parts or parts[0] != name or ".." in parts:
                raise SystemExit(f"the archive holds {m.name}, not part of {name}")
        for m in members:
            if m.isfile():
                target = out / m.name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(tar.extractfile(m).read())
    return out / name


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    print(unpack(*read(sys.stdin.read()), Path(sys.argv[1])))
