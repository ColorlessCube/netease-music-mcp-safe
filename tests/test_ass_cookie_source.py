"""Synthetic tests for the optional ASS session mode."""
import json
import os
import tempfile
import threading
import unittest
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import HTTPError
from uuid import uuid4

import ass_cookie_source as ass
import server


def cookie(name, value, **overrides):
    return {
        "name": name, "value": value, "domain": ".music.163.com", "path": "/",
        "hostOnly": False, "secure": True, "httpOnly": True,
        "sameSite": "lax", "session": True, "storeId": "0", **overrides,
    }


def fixture(now):
    return {
        "format": "ass-cookie-session", "schema_version": 1,
        "site_id": "netease", "account_id": "new",
        "producer_id": str(uuid4()), "snapshot_id": str(uuid4()),
        "ordering_mode": "snapshot_created_at",
        "snapshot_created_at": now.isoformat(), "observed_at": now.isoformat(),
        "state": "captured", "source_origins": [ass.ORIGIN],
        "cookies": [cookie("MUSIC_U", "synthetic-session"), cookie("__csrf", "synthetic-csrf"),
                    cookie("analytics", "must-not-forward")],
    }


class AssSourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.now = datetime.now(timezone.utc)
        self.bundle = fixture(self.now)
        self.token_path = root / "reader.key"
        self.token_path.write_text("ass_" + "a" * 32 + "_" + "b" * 43 + "\n")
        os.chmod(self.token_path, 0o600)
        self.config_data = {
            "origin": "https://ass.example.test:18443",
            "key_file": str(self.token_path), "key_id": str(uuid4()),
            "tenant_id": str(uuid4()), "secret_id": str(uuid4()),
            "account_id": "new", "netease_user_id": 123,
        }
        self.config_path = root / "config.json"
        self.config_path.write_text(json.dumps(self.config_data))
        os.chmod(self.config_path, 0o600)
        self.config = ass.AssConfig.load(str(self.config_path))

    def test_cookie_subset(self):
        got = ass.session_cookie(json.dumps(self.bundle), "new", now=self.now)
        self.assertEqual(got, "MUSIC_U=synthetic-session; __csrf=synthetic-csrf")

    def test_wrong_scope_format_or_extra_capture_is_rejected(self):
        for change in [
            {"source_origins": [ass.ORIGIN, "https://other.example.test"]},
            {"account_id": "wrong"}, {"site_id": "douban"}, {"schema_version": True},
            {"format": "ass-browser-session"}, {"pages": []}, {"state": "invalid"},
            {"cookies": [cookie("MUSIC_U", "synthetic", domain=".other.example.test"),
                         cookie("__csrf", "synthetic")]},
        ]:
            with self.subTest(change=tuple(change)), self.assertRaises(ass.AssCookieError):
                ass.session_cookie(json.dumps({**self.bundle, **change}), "new", now=self.now)

    def test_malformed_duplicate_and_expired_cookies_are_rejected(self):
        for changes in [
            self.bundle["cookies"] + [cookie("MUSIC_U", "other", domain=".163.com")],
            self.bundle["cookies"] + [self.bundle["cookies"][0]],
            [cookie("MUSIC_U", "x; injection=y"), self.bundle["cookies"][1]],
            [cookie("MUSIC_U", "x", path="/only-some-paths"), self.bundle["cookies"][1]],
            [cookie("MUSIC_U", "x", session=False, expirationDate=self.now.timestamp() - 1),
             self.bundle["cookies"][1]],
            [self.bundle["cookies"][0]],
        ]:
            with self.assertRaises(ass.AssCookieError):
                ass.session_cookie(json.dumps({**self.bundle, "cookies": changes}), "new", now=self.now)
        with self.assertRaises(ass.AssCookieError):
            ass.session_cookie(json.dumps(self.bundle), "new", now=self.now + timedelta(hours=2))
        with self.assertRaises(ass.AssCookieError):
            ass.session_cookie('{"format":"duplicate",' + json.dumps(self.bundle)[1:], "new")

    def test_private_config_key_and_no_redirect(self):
        os.chmod(self.config_path, 0o644)
        with self.assertRaises(ass.AssCookieError):
            ass.AssConfig.load(str(self.config_path))
        os.chmod(self.config_path, 0o600)
        symlink = self.config_path.with_suffix(".link")
        symlink.symlink_to(self.config_path)
        with self.assertRaises(ass.AssCookieError):
            ass.AssConfig.load(str(symlink))
        os.chmod(self.token_path, 0o644)
        with self.assertRaisesRegex(ass.AssCookieError, "^invalid_ass_read_key$"):
            ass.AssCookieSource(self.config).read()
        self.assertIsNone(ass.RefuseRedirect().redirect_request(None, None, 302, "", {}, "https://evil.test"))

    def test_reader_binding_before_and_after_value(self):
        source = ass.AssCookieSource(self.config)
        status = {
            "key_id": self.config.key_id, "tenant_id": self.config.tenant_id,
            "active_grant_count": 1, "value_scope_authorized": True, "revision": 1,
            "checked_at": self.now.isoformat(), "expires_at": None,
        }
        meta = {"name": "cookie.netease.new", "id": self.config.secret_id, "current_version": 5}
        value = {"name": "cookie.netease.new", "version": 5, "value": json.dumps(self.bundle)}
        with patch.object(source, "_get", side_effect=[status, meta, value, meta]) as get:
            self.assertIn("MUSIC_U=synthetic-session", source.read())
            self.assertEqual(
                [c.args[0] for c in get.call_args_list],
                ["/api/v1/secrets/access-status", "/api/v1/secrets/cookie.netease.new/metadata",
                 "/api/v1/secrets/cookie.netease.new/value", "/api/v1/secrets/cookie.netease.new/metadata"],
            )
        with patch.object(source, "_get", side_effect=[{**status, "active_grant_count": 2}]) as get:
            with self.assertRaisesRegex(ass.AssCookieError, "^ass_read_scope_mismatch$"):
                source.read()
            self.assertEqual(get.call_count, 1)
        with patch.object(source, "_get", side_effect=[status, meta, value, {**meta, "current_version": 6}]):
            with self.assertRaisesRegex(ass.AssCookieError, "^ass_secret_binding_changed$"):
                source.read()

    def test_jsonrpc_status_and_business_read_pin_account(self):
        fake_source = SimpleNamespace(config=self.config, read=lambda: "MUSIC_U=synthetic-session; __csrf=synthetic-csrf")
        calls = []

        def request(url, *, cookie, data=None):
            calls.append(url)
            self.assertEqual(cookie, "MUSIC_U=synthetic-session; __csrf=synthetic-csrf")
            if url.endswith("/account/get"):
                return {"code": 200, "profile": {"userId": 123}, "account": {"id": 123}}, {}
            return {"code": 200, "playlist": []}, {}

        with (
            patch.object(server, "ASS_NETEASE_CONFIG_FILE", str(self.config_path)),
            patch.object(server, "ASS_NETEASE_SOURCE", fake_source),
            patch.object(server, "ASS_NETEASE_RECENT", None),
            patch.object(server, "_session_manager", side_effect=AssertionError("Must not use native source")),
            patch.object(server, "_raw_netease_request", side_effect=request),
        ):
            def rpc(url, token, tool):
                req = urllib.request.Request(
                    url,
                    data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                     "params": {"name": tool, "arguments": {}}}).encode(),
                    headers={"Authorization": f"Bearer {token}",
                             "Accept": "application/json", "Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=3) as resp:
                    return json.loads(resp.read())["result"]["content"][0]["text"]

            token = "synthetic_mcp_test_token_123456"
            with patch.object(server, "ACCESS_TOKEN", token):
                httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.MCPHandler)
                thread = threading.Thread(target=httpd.serve_forever, daemon=True)
                thread.start()
                try:
                    url = f"http://127.0.0.1:{httpd.server_address[1]}/mcp"
                    status = json.loads(rpc(url, token, "get_netease_login_status"))
                    self.assertEqual(status["source"], "ass_cookie_v1")
                    self.assertTrue(status["authenticated"])
                    self.assertNotIn("user_id", status)
                    self.assertNotIn("synthetic", json.dumps(status))
                    rpc(url, token, "list_my_playlists")
                    self.assertIn("uid=123", calls[-1])
                finally:
                    httpd.shutdown()
                    httpd.server_close()
                    thread.join(timeout=3)
            self.assertFalse({t["name"] for t in server.available_tools()} & server.SESSION_MUTATING_TOOL_NAMES)
            for name in server.SESSION_MUTATING_TOOL_NAMES:
                with self.assertRaises(server.NetEaseAssCookieError):
                    server.call_tool(name, {})

    def test_wrong_account_blocks_business_request(self):
        fake_source = SimpleNamespace(config=self.config, read=lambda: "MUSIC_U=wrong; __csrf=wrong")
        with (
            patch.object(server, "ASS_NETEASE_CONFIG_FILE", str(self.config_path)),
            patch.object(server, "ASS_NETEASE_SOURCE", fake_source),
            patch.object(server, "ASS_NETEASE_RECENT", None),
            patch.object(server, "_session_manager", side_effect=AssertionError("Must not fall back")),
            patch.object(server, "_raw_netease_request", return_value=({"profile": {"userId": 123}, "account": {"id": 456}}, {})) as request,
        ):
            with self.assertRaises(server.NetEaseAssCookieError) as error:
                server.call_tool("list_my_playlists", {})
            self.assertNotIn("456", str(error.exception))
            self.assertEqual(request.call_count, 1)
            self.assertTrue(request.call_args.args[0].endswith("/account/get"))

    def test_upstream_redirect_or_other_origin_never_forwards(self):
        with (
            patch.object(server, "ASS_NETEASE_CONFIG_FILE", str(self.config_path)),
            patch.object(server.NETEASE_STRICT_OPENER, "open",
                         side_effect=HTTPError(ass.ORIGIN, 302, "", {}, None)) as opener,
        ):
            with self.assertRaises(server.NetEaseAssCookieError):
                server._raw_netease_request("https://third-party.test/api/anything", cookie="synthetic")
            opener.assert_not_called()
            with self.assertRaises(server.NetEaseHTTPFailure):
                server._raw_netease_request(ass.ORIGIN + "/api/anything", cookie="synthetic")
            self.assertEqual(opener.call_count, 1)
