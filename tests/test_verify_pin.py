import contextlib
import http.client
import io
import unittest
import urllib.error
from unittest import mock

import verify_pin as v

SHA = "0123456789abcdef0123456789abcdef01234567"
PATH = f"/home/runner/work/_actions/Zipstack/pq-tls-check/{SHA}"


def answering(status):
    calls = []

    def fetch(url, token):
        calls.append((url, token))
        return {"status": status}

    return fetch, calls


class PinnedRef(unittest.TestCase):
    def test_reads_owner_repo_and_ref(self):
        self.assertEqual(v.pinned_ref(PATH), ("Zipstack", "pq-tls-check", SHA))
        self.assertEqual(v.pinned_ref(f"/r/_actions/o/r/{SHA}/sub"), ("o", "r", SHA))

    def test_local_checkout_has_no_pin(self):
        self.assertIsNone(v.pinned_ref("/home/runner/work/repo/repo"))

    def test_truncated_path_is_refused(self):
        with self.assertRaises(v.Refused):
            v.pinned_ref("/home/runner/work/_actions/Zipstack")


class Verify(unittest.TestCase):
    def test_on_main_passes(self):
        for status in ("behind", "identical"):
            with self.subTest(status=status):
                fetch, calls = answering(status)
                self.assertIn("is on main", v.verify(PATH, "https://api/", "t", fetch))
                self.assertEqual(
                    calls,
                    [
                        (
                            f"https://api/repos/Zipstack/pq-tls-check/compare/main...{SHA}",
                            "t",
                        )
                    ],
                )

    def test_off_main_is_refused(self):
        for status in ("ahead", "diverged", None):
            with self.subTest(status=status):
                fetch, _ = answering(status)
                with self.assertRaisesRegex(v.Refused, "is not on"):
                    v.verify(PATH, "https://api", "", fetch)

    def test_tag_or_short_sha_is_refused_without_a_call(self):
        for ref in ("v1", "main", SHA[:7], SHA.upper()):
            with self.subTest(ref=ref):
                fetch, calls = answering("identical")
                path = f"/w/_actions/Zipstack/pq-tls-check/{ref}"
                with self.assertRaisesRegex(v.Refused, "not a full commit SHA"):
                    v.verify(path, "https://api", "", fetch)
                self.assertEqual(calls, [])

    def test_local_run_makes_no_call(self):
        fetch, calls = answering("diverged")
        self.assertIn(
            "local checkout", v.verify("/w/repo/repo", "https://api", "", fetch)
        )
        self.assertEqual(calls, [])


class FetchJson(unittest.TestCase):
    def error(self, code):
        return urllib.error.HTTPError("u", code, "x", {}, None)

    def test_client_error_is_refused_at_once(self):
        with mock.patch.object(
            v.urllib.request, "urlopen", side_effect=self.error(404)
        ) as m:
            with self.assertRaisesRegex(v.Refused, "answered 404"):
                v.fetch_json("https://api/x", "")
        self.assertEqual(m.call_count, 1)

    def test_server_errors_are_retried_then_unconfirmed(self):
        with (
            mock.patch.object(
                v.urllib.request, "urlopen", side_effect=self.error(502)
            ) as m,
            mock.patch.object(v.time, "sleep"),
        ):
            with self.assertRaisesRegex(v.Unconfirmed, "after 3 attempts"):
                v.fetch_json("https://api/x", "")
        self.assertEqual(m.call_count, 3)

    def test_network_error_then_success(self):
        response = mock.MagicMock()
        response.__enter__.return_value = io.BytesIO(b'{"status": "behind"}')
        with (
            mock.patch.object(
                v.urllib.request,
                "urlopen",
                side_effect=[urllib.error.URLError("down"), response],
            ),
            mock.patch.object(v.time, "sleep"),
        ):
            self.assertEqual(v.fetch_json("https://api/x", "tok"), {"status": "behind"})

    def ok(self, body=b'{"status": "behind"}'):
        response = mock.MagicMock()
        response.__enter__.return_value = io.BytesIO(body)
        return response

    def test_token_is_sent_as_a_bearer_header(self):
        with mock.patch.object(v.urllib.request, "urlopen", return_value=self.ok()) as m:
            v.fetch_json("https://api/x", "tok")
        self.assertEqual(m.call_args[0][0].get_header("Authorization"), "Bearer tok")
        with mock.patch.object(v.urllib.request, "urlopen", return_value=self.ok()) as m:
            v.fetch_json("https://api/x", "")
        self.assertIsNone(m.call_args[0][0].get_header("Authorization"))

    def test_rate_limits_are_retried_after_retry_after(self):
        for code, headers in (
            (429, {}),
            (403, {"Retry-After": "7"}),
            (429, {"Retry-After": str(v.MAX_WAIT)}),
        ):
            with self.subTest(code=code, headers=headers):
                limited = urllib.error.HTTPError("u", code, "x", headers, None)
                with (
                    mock.patch.object(
                        v.urllib.request, "urlopen", side_effect=[limited, self.ok()]
                    ),
                    mock.patch.object(v.time, "sleep") as sleep,
                ):
                    self.assertEqual(
                        v.fetch_json("https://api/x", ""), {"status": "behind"}
                    )
                sleep.assert_called_once_with(int(headers.get("Retry-After", 2)))

    def test_a_limit_that_waiting_cannot_clear_is_unconfirmed_at_once(self):
        for code, headers in (
            (429, {"Retry-After": str(v.MAX_WAIT + 1)}),
            (403, {"X-RateLimit-Remaining": "0"}),
            (403, {"X-RateLimit-Remaining": "0", "Retry-After": "1"}),
        ):
            with self.subTest(code=code, headers=headers):
                limited = urllib.error.HTTPError("u", code, "x", headers, None)
                with (
                    mock.patch.object(
                        v.urllib.request, "urlopen", side_effect=limited
                    ) as m,
                    mock.patch.object(v.time, "sleep") as sleep,
                ):
                    with self.assertRaisesRegex(v.Unconfirmed, "rate limit"):
                        v.fetch_json("https://api/x", "")
                self.assertEqual(m.call_count, 1)
                sleep.assert_not_called()

    def test_a_body_that_is_not_json_is_retried(self):
        with (
            mock.patch.object(
                v.urllib.request,
                "urlopen",
                side_effect=[self.ok(b"<html>proxy</html>"), self.ok()],
            ),
            mock.patch.object(v.time, "sleep"),
        ):
            self.assertEqual(v.fetch_json("https://api/x", ""), {"status": "behind"})

    def test_plain_403_is_refused_at_once(self):
        with mock.patch.object(
            v.urllib.request, "urlopen", side_effect=self.error(403)
        ) as m:
            with self.assertRaisesRegex(v.Refused, "answered 403"):
                v.fetch_json("https://api/x", "")
        self.assertEqual(m.call_count, 1)

    def test_403_naming_a_rate_limit_is_unconfirmed_at_once(self):
        body = b'{"message": "You have exceeded a secondary rate limit."}'
        error = urllib.error.HTTPError("u", 403, "x", {}, io.BytesIO(body))
        with mock.patch.object(v.urllib.request, "urlopen", side_effect=error) as m:
            with self.assertRaisesRegex(v.Unconfirmed, "secondary rate limit"):
                v.fetch_json("https://api/x", "")
        self.assertEqual(m.call_count, 1)

    def test_404_naming_a_rate_limit_is_still_refused(self):
        error = urllib.error.HTTPError("u", 404, "x", {}, io.BytesIO(b"rate limit"))
        with mock.patch.object(v.urllib.request, "urlopen", side_effect=error):
            with self.assertRaises(v.Refused):
                v.fetch_json("https://api/x", "")

    def test_403_whose_body_cannot_be_read_is_refused(self):
        class Unreadable(io.BytesIO):
            def read(self, *args):
                raise OSError("reset")

        error = urllib.error.HTTPError("u", 403, "x", {}, Unreadable())
        with mock.patch.object(v.urllib.request, "urlopen", side_effect=error):
            with self.assertRaisesRegex(v.Refused, "answered 403"):
                v.fetch_json("https://api/x", "")

    def test_403_with_another_message_is_refused(self):
        body = b'{"message": "Resource not accessible by integration"}'
        error = urllib.error.HTTPError("u", 403, "x", {}, io.BytesIO(body))
        with mock.patch.object(v.urllib.request, "urlopen", side_effect=error):
            with self.assertRaisesRegex(v.Refused, "answered 403"):
                v.fetch_json("https://api/x", "")

    def test_errors_while_reading_the_body_are_retried(self):
        for exc in (
            http.client.RemoteDisconnected("closed"),
            http.client.IncompleteRead(b""),
            ConnectionResetError(),
        ):
            with self.subTest(exc=type(exc).__name__):
                with (
                    mock.patch.object(
                        v.urllib.request, "urlopen", side_effect=[exc, self.ok()]
                    ),
                    mock.patch.object(v.time, "sleep"),
                ):
                    self.assertEqual(
                        v.fetch_json("https://api/x", ""), {"status": "behind"}
                    )

    def test_a_non_object_body_is_refused(self):
        with mock.patch.object(v.urllib.request, "urlopen", return_value=self.ok(b"[]")):
            with self.assertRaisesRegex(v.Refused, "no JSON object"):
                v.fetch_json("https://api/x", "")

    def test_non_https_url_is_refused(self):
        with mock.patch.object(v.urllib.request, "urlopen") as m:
            with self.assertRaisesRegex(v.Refused, "non-https"):
                v.fetch_json("file:///etc/passwd", "")
        m.assert_not_called()


class Main(unittest.TestCase):
    def run_main(self, env):
        out = io.StringIO()
        with (
            mock.patch.dict(v.os.environ, env, clear=True),
            contextlib.redirect_stdout(out),
        ):
            return v.main(), out.getvalue()

    def test_tag_pin_fails_with_an_annotation(self):
        code, out = self.run_main({"GITHUB_ACTION_PATH": "/w/_actions/o/r/v1"})
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("::error::pin o/r@v1"))

    def test_main_passes_the_token_and_api_url(self):
        env = {
            "GITHUB_ACTION_PATH": PATH,
            "GITHUB_API_URL": "https://ghe/api",
            "GH_TOKEN": "tok",
        }
        with mock.patch.object(
            v, "fetch_json", return_value={"status": "identical"}
        ) as f:
            code, _ = self.run_main(env)
        self.assertEqual(code, 0)
        f.assert_called_once_with(
            f"https://ghe/api/repos/Zipstack/pq-tls-check/compare/main...{SHA}", "tok"
        )

    def test_unconfirmed_warns_and_passes(self):
        with mock.patch.object(v, "fetch_json", side_effect=v.Unconfirmed("down")):
            code, out = self.run_main({"GITHUB_ACTION_PATH": PATH})
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("::warning::could not confirm"))

    def test_local_run_passes(self):
        code, out = self.run_main({"GITHUB_ACTION_PATH": "/w/repo/repo"})
        self.assertEqual((code, "local checkout" in out), (0, True))


if __name__ == "__main__":
    unittest.main()
