import http.server
import json
import os
import re
import socketserver
import subprocess
import sys
import threading
import unittest
from urllib.parse import parse_qs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import totolink_reset as tr


class FakeState:
    def __init__(self, authed=False):
        self.credentials = {
            "USER_NAME": "oldadmin",
            "USER_PASSWORD": "OldPass123",
            "DEF_USER_NAME": "oldadmin",
            "DEF_USER_PASSWORD": "OldPass123",
        }
        self.authed = authed
        self.token = "a" * 32
        self.requests = []
        self.injections = []
        self.wps_pin = None


def make_handler(state):
    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "FakeBoa/1.0"
        sys_version = ""

        def log_message(self, *args):
            pass

        def _send(self, code, body=b"", headers=None):
            self.send_response(code)
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _token_page(self):
            return (
                '<html><body><form action=/boafrm/formLogout method=POST>'
                '<input name="sessionCheck" id="sessionCheck" type="hidden" value="%s">'
                "</form></body></html>" % state.token
            ).encode()

        def do_GET(self):
            path = self.path
            state.requests.append(("GET", path))
            if path == "/login.htm":
                self._send(
                    200,
                    b"<html><head><title>TOTOLINK</title></head><body>login</body></html>",
                    {"Content-Type": "text/html"},
                )
            elif path in ("/logout.htm", "/password.htm"):
                if state.authed:
                    self._send(200, self._token_page(), {"Content-Type": "text/html"})
                else:
                    self._send(302, b"", {"Location": "/login.htm?t=1"})
            else:
                self._send(404, b"not found")

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length)
            path = self.path
            state.requests.append(("POST", path))

            if "formWsc" in path:
                fields = parse_qs(body.decode("utf-8", "replace"))
                local_pin = fields.get("localPin", [""])[0]
                session_check = fields.get("sessionCheck", [""])[0]
                accepted = (not state.authed) or (session_check == state.token)
                state.injections.append(
                    {"localPin": local_pin, "sessionCheck": session_check, "accepted": accepted}
                )
                if not accepted:
                    self._send(
                        403,
                        b"<html><body>Your client does not have permission to change the settings.</body></html>",
                        {"Content-Type": "text/html"},
                    )
                    return
                lead = local_pin.split(";", 1)[0]
                if lead.isdigit():
                    state.wps_pin = lead
                for match in re.finditer(r"flash set ([A-Z0-9_]+) ([^;#]+)", local_pin):
                    name, value = match.group(1), match.group(2).strip()
                    state.credentials[name] = value
                self._send(
                    302,
                    b"",
                    {"Location": "http://%s/countDownPage.htm?t=1" % self.headers.get("Host", "127.0.0.1")},
                )
                return

            if path == "/boafrm/formLogin":
                try:
                    data = json.loads(body.decode("utf-8", "replace"))
                except json.JSONDecodeError:
                    self._send(400, b"bad request")
                    return
                username = data.get("username", "")
                password = data.get("userpass", "")
                if username != state.credentials["USER_NAME"]:
                    self._send(200, b"$('#myDiv').html(lgerr6);", {"Content-Type": "text/html"})
                elif password != state.credentials["USER_PASSWORD"]:
                    self._send(200, b"$('#myDiv').html(lgerr8);", {"Content-Type": "text/html"})
                else:
                    state.authed = True
                    self._send(200, b"", {"Content-Type": "text/html"})
                return

            self._send(404, b"not found")

    return Handler


class FakeServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class FakeRouter:
    def __init__(self, authed=False):
        self.state = FakeState(authed=authed)
        self.httpd = FakeServer(("127.0.0.1", 0), make_handler(self.state))
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


class ValidationTests(unittest.TestCase):
    def test_generate_credentials(self):
        for _ in range(50):
            username, password = tr.generate_credentials()
            tr.validate_username(username)
            tr.validate_password(password)
            self.assertEqual(len(password), 14)
            self.assertTrue(any(c.isalpha() for c in password))
            self.assertTrue(any(c.isdigit() for c in password))

    def test_validate_rejects_bad_username(self):
        for bad in ["", "a" * 16, "a b", "a;b", "admin!", "üser"]:
            with self.assertRaises(tr.ResetError):
                tr.validate_username(bad)
        tr.validate_username("a")
        tr.validate_username("admin1234")

    def test_validate_rejects_bad_password(self):
        for bad in ["", "Ab1", "Abc 12345", "A" * 16, "abc123!", "üser1234"]:
            with self.assertRaises(tr.ResetError):
                tr.validate_password(bad)

    def test_validate_wps_pin(self):
        tr.validate_wps_pin("12345670")
        for bad in ["", "1234", "1234567a", "123456789", "1234 567"]:
            with self.assertRaises(tr.ResetError):
                tr.validate_wps_pin(bad)

    def test_normalize_host(self):
        self.assertEqual(tr.normalize_host(" 192.168.0.1 "), "192.168.0.1")
        self.assertEqual(tr.normalize_host("http://192.168.0.1/login.htm"), "192.168.0.1")
        with self.assertRaises(tr.ResetError):
            tr.normalize_host("   ")

    def test_build_payload_and_length(self):
        payload, total = tr.build_localpin_payload("1", "flash set USER_NAME newadmin")
        self.assertEqual(payload, "1;flash set USER_NAME newadmin;#")
        self.assertEqual(total, len(tr.LOCALPIN_PREFIX) + len(payload))
        self.assertLess(total, tr.LOCALPIN_BUFFER)

        # Payload terpanjang yang realistis: password 15 karakter + lead PIN 8 digit.
        payload, total = tr.build_localpin_payload(
            "12345670", "flash set DEF_USER_PASSWORD " + "A" * 15
        )
        self.assertLess(total, tr.LOCALPIN_BUFFER)

        with self.assertRaises(tr.ResetError):
            tr.build_localpin_payload("1", "x" * 100)
        with self.assertRaises(tr.ResetError):
            tr.build_localpin_payload("abc", "flash set USER_NAME x")

    def test_extract_session_token(self):
        html = (
            '<input name="sessionCheck" id="sessionCheck" type="hidden" '
            'value="262669af704a0d75093a6ebcf07a341f">'
        )
        self.assertEqual(
            tr.extract_session_token(html), "262669af704a0d75093a6ebcf07a341f"
        )
        self.assertIsNone(tr.extract_session_token("<html></html>"))
        self.assertIsNone(tr.extract_session_token('<input name="other" value="abc">'))

    def test_login_body(self):
        data = json.loads(tr.build_login_body("admin1234", "Abcdef123456").decode())
        self.assertEqual(data["topicurl"], "setting/setUserLogin")
        self.assertEqual(data["username"], "admin1234")
        self.assertEqual(data["userpass"], "Abcdef123456")
        self.assertEqual(data["checkcode"], "")
        self.assertEqual(data["submit-url"], "/login.htm")


class FakeRouterFlowTests(unittest.TestCase):
    def _client(self, fake, **kwargs):
        options = dict(
            host="127.0.0.1",
            port=fake.port,
            verbose=False,
            wait_timeout=5,
            request_timeout=5,
        )
        options.update(kwargs)
        return tr.TotolinkClient(**options)

    def test_fresh_flow_sets_credentials(self):
        with FakeRouter(authed=False) as fake:
            client = self._client(fake)
            self.assertIn("FakeBoa", client.check_target())
            client.reset_credentials(
                "newadmin", "NewPass12345", verify_attempts=3, verify_interval=0.01
            )
            state = fake.state
            self.assertEqual(state.credentials["USER_NAME"], "newadmin")
            self.assertEqual(state.credentials["USER_PASSWORD"], "NewPass12345")
            self.assertEqual(state.credentials["DEF_USER_NAME"], "newadmin")
            self.assertEqual(state.credentials["DEF_USER_PASSWORD"], "NewPass12345")
            self.assertTrue(state.authed)
            self.assertEqual(len(state.injections), 4)
            self.assertTrue(all(item["sessionCheck"] == "" for item in state.injections))
            self.assertEqual(state.wps_pin, "1")
            wsc_paths = [
                path
                for method, path in state.requests
                if method == "POST" and "formWsc" in path
            ]
            self.assertTrue(any("/login.htm/../boafrm/formWsc" in p for p in wsc_paths))

    def test_authenticated_fallback_uses_sessioncheck(self):
        with FakeRouter(authed=True) as fake:
            client = self._client(fake)
            client.reset_credentials(
                "newadmin", "NewPass12345", verify_attempts=3, verify_interval=0.01
            )
            state = fake.state
            self.assertEqual(state.credentials["USER_NAME"], "newadmin")
            self.assertEqual(state.credentials["USER_PASSWORD"], "NewPass12345")
            accepted = [item for item in state.injections if item["accepted"]]
            rejected = [item for item in state.injections if not item["accepted"]]
            self.assertEqual(len(accepted), 4)
            self.assertGreaterEqual(len(rejected), 1)
            self.assertTrue(all(item["sessionCheck"] == state.token for item in accepted))

    def test_login_statuses(self):
        with FakeRouter(authed=False) as fake:
            client = self._client(fake)
            self.assertEqual(client.login("wronguser", "whatever")[0], "bad_username")
            self.assertEqual(client.login("oldadmin", "wrongpass")[0], "bad_password")
            self.assertEqual(client.login("oldadmin", "OldPass123")[0], "ok")

    def test_wps_pin_lead_token(self):
        with FakeRouter(authed=False) as fake:
            client = self._client(fake, lead_token="12345670")
            client.reset_credentials(
                "newadmin", "NewPass12345", verify_attempts=3, verify_interval=0.01
            )
            self.assertEqual(fake.state.wps_pin, "12345670")

    def test_permission_denied_without_session(self):
        with FakeRouter(authed=True) as fake:
            client = self._client(fake)
            # Paksa kondisi "terkunci": sesi aktif tetapi token tidak bisa diambil.
            client.fetch_session_token = lambda: None
            with self.assertRaises(tr.PermissionDenied):
                client.inject_command("flash set USER_NAME newadmin")


class CliTests(unittest.TestCase):
    def _run(self, args, **kwargs):
        return subprocess.run(
            [sys.executable, os.path.join(ROOT, "totolink_reset.py")] + args,
            capture_output=True,
            text=True,
            timeout=30,
            **kwargs,
        )

    def test_dry_run_noninteractive(self):
        proc = self._run(
            [
                "--ip",
                "192.0.2.10",
                "--username",
                "testadmin",
                "--password",
                "TestPass123",
                "--dry-run",
            ]
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Username baru : testadmin", proc.stdout)
        self.assertIn("Password baru : TestPass123", proc.stdout)
        self.assertIn("DRY RUN", proc.stdout)

    def test_interactive_prompt_dry_run(self):
        proc = self._run(["--dry-run"], input="192.0.2.10\n")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("IP tujuan router: ", proc.stdout)
        self.assertIn("Username baru : admin", proc.stdout)
        self.assertIn("DRY RUN", proc.stdout)

    def test_version(self):
        proc = self._run(["--version"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("totolink-reset " + tr.VERSION, proc.stdout)

    def test_invalid_username_exit_2(self):
        proc = self._run(
            ["--ip", "192.0.2.10", "--username", "bad name", "--dry-run"]
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("GAGAL", proc.stderr)

    def test_invalid_wps_pin_exit_2(self):
        proc = self._run(["--ip", "192.0.2.10", "--wps-pin", "1234", "--dry-run"])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("GAGAL", proc.stderr)


if __name__ == "__main__":
    unittest.main()
