import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from brutesentry.detector import Alert
from brutesentry.reporter import print_alert


def _print_alert_with_encoding(encoding: str) -> str:
    """Runs print_alert with stdout swapped for one that uses `encoding`."""
    alert = Alert(
        ip="1.2.3.4",
        username="admin",
        failure_count=5,
        window_seconds=60.0,
        first_seen=0.0,
        last_seen=10.0,
        severity="LOW",
    )
    buffer = io.BytesIO()
    fake_stdout = io.TextIOWrapper(buffer, encoding=encoding)
    real_stdout = sys.stdout
    sys.stdout = fake_stdout
    try:
        print_alert(alert)
        fake_stdout.flush()
        # Read before fake_stdout goes away: closing it closes the buffer.
        written = buffer.getvalue()
    finally:
        sys.stdout = real_stdout
    return written.decode(encoding)


def test_alert_prints_on_legacy_windows_encoding():
    # cp1252 is what Windows uses for piped/redirected output, and it has
    # no arrow character. This used to crash with UnicodeEncodeError.
    output = _print_alert_with_encoding("cp1252")
    assert "1.2.3.4" in output
    assert "->" in output
    assert "\u2192" not in output


def test_alert_keeps_arrow_when_encoding_supports_it():
    output = _print_alert_with_encoding("utf-8")
    assert "\u2192" in output


if __name__ == "__main__":
    test_alert_prints_on_legacy_windows_encoding()
    test_alert_keeps_arrow_when_encoding_supports_it()
    print("All tests passed.")
