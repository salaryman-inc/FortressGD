"""Retry behaviour of tests.support.download_upstream_file, with the network mocked out."""

from __future__ import annotations

import io
import socket
import tempfile
import unittest
from email.message import Message
from http.client import IncompleteRead
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError, URLError

from tests import support

URL = support.UPSTREAM_RAW.format(commit="001aa128b1cd80dc4e47e823c360bccf45ed6bad", path="core/io/file_access_pack.cpp")
BODY = b"// upstream source\n"


def _http_error(code: int, retry_after: str | None = None) -> HTTPError:
    headers = Message()
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return HTTPError(URL, code, "error", headers, io.BytesIO(b""))


def _ok(body: bytes = BODY) -> io.BytesIO:
    # BytesIO is a context manager with read(), which is all the code uses.
    return io.BytesIO(body)


class _FailingRead:
    """A response whose body read fails, as when the connection drops mid-transfer."""

    def __init__(self, err: BaseException) -> None:
        self.err = err

    def __enter__(self) -> "_FailingRead":
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def read(self) -> bytes:
        raise self.err


class DownloadUpstreamFileRetryTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dest = Path(tmp.name) / "core" / "io" / "file_access_pack.cpp"

        self.sleep = self._patch("time.sleep")
        # Jitter at its upper bound, so the expected backoff delays are exact.
        self.uniform = self._patch("random.uniform", side_effect=lambda lo, hi: hi)
        # Keep the retry notices out of the test output.
        self._patch("sys.stderr", new_callable=io.StringIO)

    def _patch(self, target: str, **kwargs: object) -> mock.MagicMock:
        patcher = mock.patch(target, **kwargs)
        patched = patcher.start()
        self.addCleanup(patcher.stop)
        return patched

    def _download(self, *responses: object) -> mock.MagicMock:
        with mock.patch("urllib.request.urlopen", side_effect=list(responses)) as urlopen:
            support.download_upstream_file("4.6.2", "core/io/file_access_pack.cpp", self.dest)
        return urlopen

    def test_429_with_retry_after_waits_that_long(self) -> None:
        urlopen = self._download(_http_error(429, "7"), _ok())
        self.assertEqual(urlopen.call_count, 2)
        self.assertEqual(urlopen.call_args.args[0], URL)
        self.assertEqual(self.sleep.call_args_list, [mock.call(7.0)])
        self.uniform.assert_not_called()
        self.assertEqual(self.dest.read_bytes(), BODY)

    def test_retry_after_is_capped(self) -> None:
        self._download(_http_error(429, "3600"), _ok())
        self.assertEqual(self.sleep.call_args_list, [mock.call(support.DOWNLOAD_RETRY_AFTER_CAP)])
        self.assertLessEqual(support.DOWNLOAD_RETRY_AFTER_CAP, 60)

    def test_429_without_retry_after_backs_off_exponentially_with_jitter(self) -> None:
        urlopen = self._download(_http_error(429), _http_error(429), _http_error(429), _ok())
        self.assertEqual(urlopen.call_count, 4)
        # Backoff of 1, 2, 4 s, each plus jitter of up to the same again.
        self.assertEqual(self.uniform.call_args_list, [mock.call(0, 1.0), mock.call(0, 2.0), mock.call(0, 4.0)])
        self.assertEqual(self.sleep.call_args_list, [mock.call(2.0), mock.call(4.0), mock.call(8.0)])
        self.assertEqual(self.dest.read_bytes(), BODY)

    def test_unparseable_retry_after_falls_back_to_backoff(self) -> None:
        self._download(_http_error(429, "soon"), _ok())
        self.assertEqual(self.sleep.call_args_list, [mock.call(2.0)])

    def test_5xx_is_retried(self) -> None:
        urlopen = self._download(_http_error(503), _http_error(500), _ok())
        self.assertEqual(urlopen.call_count, 3)
        self.assertEqual(self.sleep.call_count, 2)
        self.assertEqual(self.dest.read_bytes(), BODY)

    def test_connection_errors_and_timeouts_are_retried(self) -> None:
        urlopen = self._download(
            URLError(ConnectionRefusedError(111, "Connection refused")),
            URLError(socket.timeout("timed out")),
            socket.timeout("timed out"),
            ConnectionResetError(104, "Connection reset by peer"),
            _ok(),
        )
        self.assertEqual(urlopen.call_count, 5)
        self.assertEqual(self.sleep.call_count, 4)
        self.assertEqual(self.dest.read_bytes(), BODY)

    def test_failure_while_reading_body_is_retried(self) -> None:
        urlopen = self._download(_FailingRead(IncompleteRead(b"// upst", 12)), _ok())
        self.assertEqual(urlopen.call_count, 2)
        self.assertEqual(self.dest.read_bytes(), BODY)

    def test_gives_up_after_five_attempts_and_reraises_last_error(self) -> None:
        errors = [_http_error(429) for _ in range(5)]
        with self.assertRaises(HTTPError) as caught:
            self._download(*errors)
        self.assertIs(caught.exception, errors[-1])
        self.assertEqual(support.DOWNLOAD_ATTEMPTS, 5)
        self.assertEqual(self.sleep.call_count, support.DOWNLOAD_ATTEMPTS - 1)
        self.assertFalse(self.dest.exists())

    def test_partial_body_is_never_written(self) -> None:
        reads = [_FailingRead(IncompleteRead(b"// upst", 12)) for _ in range(5)]
        with self.assertRaises(IncompleteRead):
            self._download(*reads)
        self.assertEqual(list(self.dest.parent.iterdir()), [])

    def test_client_errors_are_not_retried(self) -> None:
        with self.assertRaises(HTTPError) as caught:
            self._download(_http_error(404), _ok())
        self.assertEqual(caught.exception.code, 404)
        self.sleep.assert_not_called()
        self.assertFalse(self.dest.exists())


if __name__ == "__main__":
    unittest.main()
