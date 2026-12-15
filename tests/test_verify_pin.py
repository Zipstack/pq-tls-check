import contextlib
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

    def test_server_errors_are_retried_then_refused(self):
        with (
            mock.patch.object(
                v.urllib.request, "urlopen", side_effect=self.error(502)
            ) as m,
            mock.patch.object(v.time, "sleep"),
        ):
            with self.assertRaisesRegex(v.Refused, "after 3 attempts"):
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

    def test_local_run_passes(self):
        code, out = self.run_main({"GITHUB_ACTION_PATH": "/w/repo/repo"})
        self.assertEqual((code, "local checkout" in out), (0, True))


if __name__ == "__main__":
    unittest.main()
