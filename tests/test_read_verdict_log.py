"""tools/read_verdict_log.py: a verdict printed in a run's log is written only as the run printed it."""

import base64
import hashlib
import io
import sys
import tarfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import read_verdict_log  # noqa: E402

NAME = "2026-12-25T0610Z"


def _log(member: str = f"{NAME}/anchors/a.txt", digest: str | None = None) -> str:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo(member)
        info.size = 5
        tar.addfile(info, io.BytesIO(b"valid"))
    data = buf.getvalue()
    text = base64.b64encode(data).decode("ascii")
    lines = ["a line before", f"BEGIN VERDICT {NAME} {digest or hashlib.sha256(data).hexdigest()}", text[:40], text[40:], "END VERDICT", "after"]
    return "\n".join(f"2026-12-25T06:10:00.1234567Z {line}" for line in lines)


def test_the_printed_verdict_is_written_as_printed(tmp_path):
    where = read_verdict_log.unpack(*read_verdict_log.read(_log()), tmp_path)
    assert where == tmp_path / NAME and (where / "anchors" / "a.txt").read_bytes() == b"valid"
    with pytest.raises(SystemExit):  # never over an existing verdict
        read_verdict_log.unpack(*read_verdict_log.read(_log()), tmp_path)


@pytest.mark.parametrize("log", [_log(digest="0" * 64), _log(member="elsewhere/a.txt"), _log(member=f"{NAME}/../../a.txt"),
                                 _log().rsplit("\n", 2)[0], "nothing here"])
def test_anything_else_writes_nothing(tmp_path, log):
    with pytest.raises(SystemExit):
        read_verdict_log.unpack(*read_verdict_log.read(log), tmp_path)
    assert not list(tmp_path.iterdir())
