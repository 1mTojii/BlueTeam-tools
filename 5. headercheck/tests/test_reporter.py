import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from headercheck.checker import ScanResult
from headercheck.reporter import print_result


def _print_result_with_encoding(encoding: str) -> str:
    """Runs print_result with stdout swapped for one that uses `encoding`."""
    result = ScanResult(
        url="https://example.test",
        status_code=200,
        present_headers={"X-Frame-Options": "DENY"},
    )
    buffer = io.BytesIO()
    fake_stdout = io.TextIOWrapper(buffer, encoding=encoding)
    real_stdout = sys.stdout
    sys.stdout = fake_stdout
    try:
        print_result(result)
        fake_stdout.flush()
        # Read before fake_stdout goes away: closing it closes the buffer.
        written = buffer.getvalue()
    finally:
        sys.stdout = real_stdout
    return written.decode(encoding)


def test_result_prints_on_legacy_windows_encoding():
    # cp1252 is what Windows uses for piped/redirected output, and it has
    # no tick character. This used to crash with UnicodeEncodeError.
    output = _print_result_with_encoding("cp1252")
    assert "X-Frame-Options" in output
    assert "\u2713" not in output


def test_result_keeps_tick_when_encoding_supports_it():
    output = _print_result_with_encoding("utf-8")
    assert "\u2713" in output


if __name__ == "__main__":
    test_result_prints_on_legacy_windows_encoding()
    test_result_keeps_tick_when_encoding_supports_it()
    print("All tests passed.")
