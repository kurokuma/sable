import hashlib
from pathlib import Path

from sable.backends.pocketnt import COMMIT, OBSERVER_SHA256


def test_observer_is_pinned():
    root = Path(__file__).parents[2] / "runtime"
    source = b"".join(
        (root / "patch" / n).read_bytes() for n in ("syscall.patch", "observe.cpp", "observe.hpp", "apis.hpp")
    )
    assert hashlib.sha256(source).hexdigest() == OBSERVER_SHA256
    assert COMMIT in (root / "Dockerfile").read_text("utf-8")
