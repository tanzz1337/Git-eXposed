"""Offline test suite for Git-eXposed (uses only localhost servers and temporary repositories)."""
import contextlib
import functools
import http.server
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "Git-eXposed-v2.0.0-FINAL.py")
_spec = importlib.util.spec_from_file_location("gitexposed", SCRIPT)
gx = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gx)

ANSI = re.compile(r"\x1b\[[0-9;]*m")
HAVE_GIT = shutil.which("git") is not None


def pattern(label):
    return next(p for p, name in gx.sensitive_data_patterns.items() if name.startswith(label))


def run_main(argv, stdin_text=""):
    out = io.StringIO()
    old_stdin = sys.stdin
    sys.stdin = io.StringIO(stdin_text)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            try:
                rc = gx.main(argv)
            except SystemExit as exc:  # argparse errors
                rc = exc.code
    finally:
        sys.stdin = old_stdin
    return rc, ANSI.sub("", out.getvalue())


def git(*args, cwd=None):
    subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=tester", *args],
                   cwd=cwd, check=True, capture_output=True)


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


def serve(handler):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


class StatePerTest(unittest.TestCase):
    def setUp(self):
        self._cwd = os.getcwd()
        self._tmp = tempfile.mkdtemp()
        os.chdir(self._tmp)
        gx.LAST_DOWNLOAD_REPOSITORY = None
        gx.LAST_DOWNLOAD_GIT_VALID = False
        gx.AUTO_ANSWER = None

    def tearDown(self):
        os.chdir(self._cwd)
        shutil.rmtree(self._tmp, ignore_errors=True)
        gx.AUTO_ANSWER = None


class PatternTests(unittest.TestCase):
    def test_ipv4_validates_octets(self):
        found = re.findall(pattern("IPv4"), "ok 10.0.0.1 bad 999.999.999.999 ver 2.43.0.1.5")
        self.assertEqual(found, ["10.0.0.1"])

    def test_ipv6_compressed_and_code_noise(self):
        found = re.findall(pattern("IPv6"), "a 2001:db8::1 b ::1 c std::vector d Foo::bar e 10:20:30")
        self.assertEqual(found, ["2001:db8::1", "::1"])

    def test_url_trailing_punctuation_and_quotes(self):
        found = re.findall(pattern("URLs"), "<a href='http://a.com/x'>l</a>; see https://b.org/p.")
        self.assertEqual(found, ["http://a.com/x", "https://b.org/p"])

    def test_base64_requires_padding_and_boundary(self):
        text = "t SGVsbG8gd29ybGQ= id=abcdefghij== hash 69ad3742d73faf7b90f73632104e2ac69569dc03"
        self.assertEqual(re.findall(pattern("Base64"), text), ["SGVsbG8gd29ybGQ="])

    def test_decode_base64(self):
        self.assertEqual(gx.decode_base64("SGVsbG8gd29ybGQ="), "Hello world")
        self.assertEqual(gx.decode_base64("not base64!"), "Invalid Base64 data")
        self.assertTrue(gx.decode_base64("/+8AAAAAAAA=").startswith("(binary data"))


class UrlAndSecretTests(unittest.TestCase):
    def test_normalize_target_url(self):
        self.assertEqual(gx.normalize_target_url("example.org"), "https://example.org")
        self.assertEqual(gx.normalize_target_url("http://127.0.0.1:8080/"), "http://127.0.0.1:8080")
        for bad in ("ftp://x.org", "https://u:p@x.org", "https://x.org?q=1", "https://x.org:99999", "https://x.org:abc"):
            with self.assertRaises(ValueError, msg=bad):
                gx.normalize_target_url(bad)

    def test_stripe_test_key_is_medium(self):
        self.assertEqual(gx._secret_confidence("Stripe Secret Key", "sk_test_" + "a" * 24), "MEDIUM")
        self.assertEqual(gx._secret_confidence("Stripe Secret Key", "sk_live_" + "a" * 24), "HIGH")

    def test_sendgrid_pattern(self):
        value = "SG." + "a" * 22 + "." + "b" * 22
        self.assertTrue(gx.SECRET_PATTERNS["SendGrid API Key"].search(value))

    def test_self_diagnostics(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(gx.run_self_diagnostics()["failed"], 0)

    def test_every_fore_and_style_attribute_used_exists_without_colorama(self):
        """Regression test: every Fore.X / Style.X attribute referenced
        anywhere in the script must also exist on the no-colorama fallback
        (_NoColor), or the tool crashes with AttributeError whenever
        colorama isn't installed (e.g. a minimal Termux setup) — this is
        exactly the environment the fallback exists for."""
        with open(SCRIPT, encoding="utf-8") as handle:
            source = handle.read()
        used = set(re.findall(r"Fore\.([A-Z_]+)", source)) | set(re.findall(r"Style\.([A-Z_]+)", source))

        import builtins
        real_import = builtins.__import__

        def fake_import(name, *a, **k):
            if name == "colorama":
                raise ImportError("simulated: colorama not installed")
            return real_import(name, *a, **k)

        builtins.__import__ = fake_import
        try:
            spec = importlib.util.spec_from_file_location("gx_nocolor", SCRIPT)
            gx_nc = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(gx_nc)
        finally:
            builtins.__import__ = real_import

        missing = sorted(a for a in used if not hasattr(gx_nc.Fore, a) or getattr(gx_nc.Fore, a) != "")
        self.assertEqual(missing, [], f"attribute(s) missing or non-empty on the no-colorama fallback: {missing}")

        # And the fallback must actually be usable end-to-end: the banner
        # (which exercises nearly every styling attribute) must not raise.
        with contextlib.redirect_stdout(io.StringIO()):
            gx_nc.show_banner()
            self.assertEqual(gx_nc.run_self_diagnostics()["failed"], 0)

    def test_terminal_fx_are_disabled_outside_a_real_terminal(self):
        """The typed/paused 'hacker terminal' flourish must never fire when
        stdout isn't a real tty (pipes, redirected logs, this very test
        suite) — otherwise automation would be slowed down and non-deterministic."""
        self.assertFalse(gx.INTERACTIVE_FX)

    def test_fx_type_falls_back_to_plain_print_when_disabled(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            gx._fx_type(f"{gx.Fore.LIGHTGREEN_EX}[VULN] example")
        self.assertEqual(out.getvalue(), f"{gx.Fore.LIGHTGREEN_EX}[VULN] example\n")

    def test_runs_under_a_non_utf8_stdout_encoding(self):
        """Regression test: on a legacy Windows code page (or any non-UTF-8
        stdout), printing the box-drawing banner must not crash the tool."""
        script = os.path.join(ROOT, "Git-eXposed-v2.0.0-FINAL.py")
        env = dict(os.environ, LC_ALL="C", PYTHONUTF8="0", PYTHONIOENCODING="")
        result = subprocess.run([sys.executable, script, "--self-test"],
                                capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
        self.assertIn("Summary: 6/6 passed", result.stdout)
        self.assertNotIn("UnicodeEncodeError", result.stdout + result.stderr)


@unittest.skipUnless(HAVE_GIT, "git not installed")
class GitHardeningTests(StatePerTest):
    def test_hostile_fsmonitor_does_not_execute(self):
        repo = os.path.join(self._tmp, "repo")
        os.makedirs(repo)
        git("init", "-q", cwd=repo)
        with open(os.path.join(repo, "f.txt"), "w") as handle:
            handle.write("x")
        git("add", "f.txt", cwd=repo)
        git("commit", "-q", "-m", "init", cwd=repo)
        marker = os.path.join(self._tmp, "PWNED")
        hook = os.path.join(self._tmp, "hook.sh")
        with open(hook, "w") as handle:
            handle.write(f'#!/bin/sh\ntouch "{marker}"\nprintf "\\0"\n')
        os.chmod(hook, 0o755)
        git("config", "core.fsmonitor", hook, cwd=repo)

        subprocess.run(["git", "-C", repo, "ls-files", "--cached", "--others", "--exclude-standard"], capture_output=True)
        control_triggers = os.path.exists(marker)
        if control_triggers:
            os.remove(marker)
        for args in (("ls-files", "--cached", "--others", "--exclude-standard"), ("fsck", "--full"), ("diff",), ("status",)):
            gx._git(repo, *args)
            self.assertFalse(os.path.exists(marker), f"git {args[0]} executed the hostile fsmonitor hook")
        if not control_triggers:
            self.skipTest("this git version does not run fsmonitor here; hardening could not be demonstrated")


class StaticServerBase(StatePerTest):
    """Serves a fixed behavior (redirect / generic text) for every request."""
    mode = "text"

    def setUp(self):
        super().setUp()
        mode = self.mode

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if mode == "redirect":
                    self.send_response(301)
                    self.send_header("Location", "https://www.example.test" + self.path)
                    self.end_headers()
                else:
                    body = b"Page not found - generic text error page"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.server, self.url = serve(Handler)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)


class RedirectTests(StaticServerBase):
    mode = "redirect"

    def test_redirect_is_reported_not_followed(self):
        rc, out = run_main(["--url", self.url, "--non-interactive"])
        self.assertEqual(rc, 0)
        self.assertIn("redirect not followed", out)
        self.assertIn("false negative", out)


class GenericTextServerTests(StaticServerBase):
    mode = "text"

    def test_generic_text_pages_are_not_exposure(self):
        rc, out = run_main(["--url", self.url, "--non-interactive"])
        self.assertEqual(rc, 0)
        self.assertIn("[NOT VULN]", out)
        self.assertNotIn("exposed Git metadata path", out)


@unittest.skipUnless(HAVE_GIT, "git not installed")
class ExposedRepositoryTests(StatePerTest):
    @classmethod
    def setUpClass(cls):
        cls.site = tempfile.mkdtemp()
        repo = os.path.join(cls.site, "src")
        os.makedirs(repo)
        git("init", "-q", "-b", "master", cwd=repo)
        for text, msg in (("data\n", "first commit"), ("more\n", "second commit")):
            with open(os.path.join(repo, "a.txt"), "a") as handle:
                handle.write(text)
            git("add", "a.txt", cwd=repo)
            git("commit", "-q", "-m", msg, cwd=repo)
        head = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        cls.aws_key = "AKIA" + "Q" * 16
        git("remote", "add", "origin", "https://u:tok123@example.com/r.git", cwd=repo)
        git("config", "--file", os.path.join(repo, ".git", "config"), "user.awskey", cls.aws_key, cwd=None)
        git("gc", "-q", cwd=repo)
        git("update-server-info", cwd=repo)
        cls.marker = os.path.join(cls.site, "PWNED")
        hook = os.path.join(cls.site, "hook.sh")
        with open(hook, "w") as handle:
            handle.write(f'#!/bin/sh\ntouch "{cls.marker}"\nprintf "\\0"\n')
        os.chmod(hook, 0o755)
        git("config", "core.fsmonitor", hook, cwd=repo)  # hostile config served to the tool
        os.makedirs(os.path.join(repo, ".git", "refs", "heads"), exist_ok=True)
        with open(os.path.join(repo, ".git", "refs", "heads", "master"), "w") as handle:
            handle.write(head + "\n")
        cls.webroot = os.path.join(cls.site, "root")
        os.makedirs(cls.webroot)
        shutil.move(os.path.join(repo, ".git"), os.path.join(cls.webroot, ".git"))
        cls.server, cls.url = serve(functools.partial(QuietHandler, directory=cls.webroot))

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(cls.site, ignore_errors=True)

    def test_downloaded_config_secret_is_detected_and_printed(self):
        rc, out = run_main(["--url", self.url, "--non-interactive", "--yes"])
        self.assertEqual(rc, 1)
        self.assertIn("Downloaded Metadata Secret Scan", out)
        self.assertIn("AWS Access Key", out)
        self.assertIn(self.aws_key, out)  # printed in full, consistent with other indicators

    def test_noninteractive_download_json_and_exit_code(self):
        json_path = os.path.join(self._tmp, "out.json")
        rc, out = run_main(["--url", self.url, "--non-interactive", "--yes", "--json", json_path])
        self.assertEqual(rc, 1)
        self.assertIn("https://u:tok123@example.com/r.git", out)       # credential printing is intentional
        self.assertNotIn("[-] tok123@example.com", out)                # but not duplicated as a fake e-mail
        with open(json_path, encoding="utf-8") as handle:
            raw = handle.read()
        summary = json.loads(raw)
        self.assertTrue(summary["git_exposure"]["confirmed"])
        self.assertTrue(summary["download"]["readable_git_repository"])
        self.assertNotIn("tok123", raw)                                # summary never carries secret values
        self.assertFalse(os.path.exists(self.marker), "hostile config executed code")

    def test_noninteractive_without_yes_does_not_download(self):
        rc, out = run_main(["--url", self.url, "--non-interactive"])
        self.assertEqual(rc, 1)
        self.assertFalse(os.path.exists(os.path.join(self._tmp, "git_download")))

    def test_commit_actions_blocked_without_download(self):
        rc, out = run_main(["--url", self.url], "n\nlist\nexit\nn\n")
        self.assertEqual(rc, 0)
        self.assertIn("No downloaded metadata snapshot is available", out)

    def test_repository_analysis_menu_is_reachable_and_safe(self):
        rc, out = run_main(["--url", self.url], "y\nexit\ny\n1\n6\n9\n13\nn\n")
        self.assertEqual(rc, 0)
        self.assertIn("Open Repository Analysis", out)
        self.assertGreaterEqual(out.count("GIT REPOSITORY ANALYSIS"), 2)
        self.assertFalse(os.path.exists(self.marker), "analysis menu executed hostile config")


@unittest.skipUnless(HAVE_GIT, "git not installed")
class RepositoryAnalysisMenuTests(StatePerTest):
    """Drives every numbered option (including submenus) on a repository with
    secrets in the working tree, in history, in a dangling blob, plus a
    deleted file, a branch and a tag — regression test for the menu wiring."""

    def _build_rich_repo(self):
        repo = os.path.join(self._tmp, "rich_repo")
        os.makedirs(repo)
        git("init", "-q", "-b", "main", cwd=repo)
        with open(os.path.join(repo, "readme.txt"), "w") as handle:
            handle.write("hello\n")
        git("add", "readme.txt", cwd=repo)
        git("commit", "-q", "-m", "initial", cwd=repo)

        secret_file = os.path.join(repo, "config_secret.py")
        with open(secret_file, "w") as handle:
            handle.write('AWS_KEY = "AKIA1234567890ABCD12"\nDB_PASSWORD = "SuperSecretPass123!"\n')
        git("add", "config_secret.py", cwd=repo)
        git("commit", "-q", "-m", "add secret config (oops)", cwd=repo)
        git("rm", "-q", "config_secret.py", cwd=repo)
        git("commit", "-q", "-m", "remove secret config", cwd=repo)

        git("checkout", "-q", "-b", "feature", cwd=repo)
        with open(os.path.join(repo, "feature.txt"), "w") as handle:
            handle.write("feature work\n")
        git("add", "feature.txt", cwd=repo)
        git("commit", "-q", "-m", "feature commit", cwd=repo)
        git("tag", "v1.0", cwd=repo)
        git("checkout", "-q", "main", cwd=repo)

        with open(os.path.join(repo, ".env"), "w") as handle:
            handle.write("STRIPE_SECRET_KEY=sk_live_abcdefghijklmnopqrstuvwx\nGENERIC_TOKEN=changeme\n")
        git("add", ".env", cwd=repo)
        git("commit", "-q", "-m", "add env (working tree secret)", cwd=repo)

        subprocess.run(
            ["git", "hash-object", "-w", "--stdin"], cwd=repo, check=True, capture_output=True,
            input=b"orphan blob content with secret ghp_1234567890abcdefghijklmnopqrstuvwxyz\n",
        )
        return repo

    def test_every_menu_option_runs_without_crashing(self):
        repo = self._build_rich_repo()
        sequence = []
        for n in range(1, 13):
            if n == 10:
                sequence += ["10", "1", "2", "3", "4", "5", "6"]
            elif n == 11:
                sequence += ["11", "1", "2", "3", "4", "5"]
            elif n == 12:
                sequence += ["12", "1", "2", "3", "4", "5", "6", "7", "8"]
            else:
                sequence.append(str(n))
        sequence.append("13")

        out = io.StringIO()
        old_stdin = sys.stdin
        sys.stdin = io.StringIO("\n".join(sequence) + "\n")
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                gx.repository_analysis_menu(repo)
        finally:
            sys.stdin = old_stdin

        text = ANSI.sub("", out.getvalue())
        self.assertEqual(text.count("GIT REPOSITORY ANALYSIS"), 13)
        # Secrets in the working tree, in history (with the introducing/removing
        # commits), and in a dangling blob must all surface.
        self.assertIn("sk_live_abcdefghijklmnopqrstuvwx", text)
        self.assertIn("AKIA1234567890ABCD12", text)
        self.assertIn("add secret config (oops)", text)
        self.assertIn("ghp_1234567890abcdefghijklmnopqrstuvwxyz", text)
        self.assertIn("config_secret.py", text)       # deleted-file history
        self.assertIn("v1.0", text)                   # tag discovery
        # The obvious placeholder value must never be reported as a finding.
        self.assertNotIn("changeme", text)
        for marker in ("Traceback", "AttributeError", "KeyError", "TypeError", "IndexError"):
            self.assertNotIn(marker, text)


@unittest.skipUnless(HAVE_GIT, "git not installed")
class GitConfigAuditTests(StatePerTest):
    def _repo(self):
        repo = os.path.join(self._tmp, "cfg_repo")
        os.makedirs(repo)
        git("init", "-q", cwd=repo)
        return repo

    def test_flags_disabled_tls_verification(self):
        repo = self._repo()
        git("config", "--local", "http.sslverify", "false", cwd=repo)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            findings = gx.analyze_git_configuration(repo)
        text = ANSI.sub("", out.getvalue())
        self.assertIn("http.sslverify", [k for k, _ in findings])
        self.assertIn("TLS certificate verification is disabled", text)

    def test_does_not_flag_default_or_enabled_tls_verification(self):
        repo = self._repo()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            findings = gx.analyze_git_configuration(repo)
        self.assertNotIn("http.sslverify", [k for k, _ in findings])

        git("config", "--local", "http.sslverify", "true", cwd=repo)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            findings = gx.analyze_git_configuration(repo)
        self.assertNotIn("http.sslverify", [k for k, _ in findings])


class CliTests(StatePerTest):
    def test_argument_validation(self):
        self.assertEqual(run_main(["--non-interactive"])[0], 2)
        self.assertEqual(run_main(["--json", "x.json"])[0], 2)
        self.assertEqual(run_main(["--repo", ".", "--url", "http://x"])[0], 2)

    def test_version(self):
        rc, out = run_main(["--version"])
        self.assertEqual((rc, out.strip()), (0, "Git-eXposed v2.0.0"))

    def test_unreachable_target_exits_2(self):
        rc, out = run_main(["--url", "http://127.0.0.1:1", "--non-interactive"])
        self.assertEqual(rc, 2)
        self.assertIn("Target unreachable", out)

    def test_invalid_url_exits_2(self):
        self.assertEqual(run_main(["--url", "ftp://x", "--non-interactive"])[0], 2)


if __name__ == "__main__":
    unittest.main()
