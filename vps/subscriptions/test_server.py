import base64
from http.client import HTTPConnection
import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from threading import Thread
import time
import unittest

from server import Portal, SubscriptionServer, Store, digest, password_digest, DNS_MEDIA

QUERY = base64.b64decode("AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB")


class SubscriptionTest(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(TemporaryDirectory())
        self.password = secrets.token_urlsafe(32)
        self.server = self.enterContext(SubscriptionServer(("127.0.0.1", 0), Portal))
        self.server.name = "Test VPS"
        self.server.admin_hash = digest(self.password)
        self.server.store = Store(Path(root) / "subscriptions.sqlite")
        self.forwarded = []

        def resolve(query):
            self.forwarded.append(query)
            return query[:2] + b"\x81" + query[3:]

        self.server.resolve = resolve
        thread = Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)

    def request(self, method, path, identity=None, payload=None, media="application/json"):
        headers = {"Content-Type": media}
        if identity:
            headers["Authorization"] = "Bearer " + identity
        if isinstance(payload, dict):
            payload = json.dumps(payload)
        connection = HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            connection.request(method, path, payload, headers)
            response = connection.getresponse()
            body = response.read()
            self.assertIn("no-store", response.getheader("Cache-Control"))
            if body and response.headers.get_content_type() == "application/json":
                body = json.loads(body)
            return response.status, body
        finally:
            connection.close()

    def issue(self, label, quota=0):
        status, body = self.request("POST", "/api/subscriptions", self.password,
                                    {"label": label, "days": 7, "quota": quota})
        self.assertEqual(status, 201)
        return body["key"]

    def dns(self, identity=None):
        return self.request("POST", "/dns-query", identity, QUERY, DNS_MEDIA)

    def test_subscription_permissions_and_immediate_revocation(self):
        admin = self.password
        self.assertEqual(self.request("GET", "/api/access", admin),
                         (200, {"role": "admin", "server": "Test VPS"}))
        alice = self.issue("alice.example")
        bob = self.issue("bob")
        self.assertEqual(self.request("GET", "/api/subscriptions", alice)[0], 403)
        self.assertEqual(self.request("POST", "/api/subscriptions", bob, {})[0], 403)
        self.assertEqual(self.dns()[0], 401)
        self.assertEqual(self.dns(admin)[0], 403)
        self.assertEqual(self.dns("kp_" + secrets.token_urlsafe(32))[0], 401)
        self.assertEqual(self.forwarded, [])
        self.assertEqual(self.dns(alice)[0], 200)
        _, rows = self.request("GET", "/api/subscriptions", admin)
        self.assertEqual(rows[0]["label"], "alice.example")
        self.assertNotIn("key", rows[0])
        self.assertNotIn("password_hash", rows[0])
        path = "/api/subscriptions/" + rows[0]["id"]
        self.assertEqual(self.request("DELETE", path, bob)[0], 403)
        self.assertEqual(self.request("DELETE", path, admin)[0], 204)
        self.assertEqual(self.dns(alice)[0], 401)
        self.assertEqual(self.dns(bob)[0], 200)
        self.assertEqual(self.forwarded, [QUERY, QUERY])

    def test_admin_entry_requires_admin_key(self):
        subscriber = self.issue("guest")
        status, html = self.request("GET", "/admin")
        self.assertEqual(status, 200)
        self.assertIn(b'/api/admin/access', self.request("GET", "/portal.js")[1])
        self.assertIn(b'href="/admin"', html)
        self.assertEqual(self.request("GET", "/api/admin/access")[0], 401)
        self.assertEqual(self.request("GET", "/api/admin/access", subscriber)[0], 403)
        self.assertEqual(self.request("GET", "/api/admin/access", self.password)[1]["role"], "admin")

    def test_password_login_and_session_revocation(self):
        password = "test-vps-password"
        salt = secrets.token_bytes(16)
        login = {"username": "owner", "password": password}
        path = "/api/admin/session"
        self.assertEqual(self.request("POST", path, payload=login)[0], 404)
        self.server.admin_login = ("owner", salt, password_digest(password, salt))
        self.server.admin_hash = None
        self.assertEqual(self.request("POST", path, payload={**login, "password": "wrong"})[0], 401)
        self.assertEqual(self.request("POST", path, payload={**login, "username": "other"})[0], 401)
        status, result = self.request("POST", path, payload=login)
        self.assertEqual(status, 200)
        token = result["token"]
        self.assertEqual(self.request("GET", "/api/admin/access", token)[1]["role"], "admin")
        self.assertEqual(self.dns(token)[0], 403)
        self.assertEqual(self.request("DELETE", path, token)[0], 204)
        self.assertEqual(self.request("GET", "/api/admin/access", token)[0], 401)

    def test_password_login_rate_limit(self):
        self.server.admin_login = ("owner", b"", b"")
        self.server.login_attempts.extend([time.monotonic()] * 10)
        self.assertEqual(self.request("POST", "/api/admin/session",
                                      payload={"username": "owner", "password": "test"})[0], 429)

    def test_renew_keeps_subscriber_key(self):
        key = self.issue("guest")
        _, rows = self.request("GET", "/api/subscriptions", self.password)
        path = "/api/subscriptions/" + rows[0]["id"] + "/renew"
        self.assertEqual(self.request("POST", path, self.password, {"days": 30})[0], 204)
        _, access = self.request("GET", "/api/access", key)
        self.assertGreater(access["expires"], rows[0]["expires"])
        self.assertEqual(self.request("POST", path, key, {"days": 30})[0], 403)

    def test_rotation_expiry_and_invalid_query(self):
        first = self.issue("alice")
        second = self.issue("alice")
        self.assertNotEqual(first, second)
        self.assertEqual(self.dns(first)[0], 401)
        self.assertEqual(self.request("POST", "/dns-query", second, b"bad", DNS_MEDIA)[0], 400)
        self.server.store.query("UPDATE subscriptions SET expires=?", (int(time.time()) - 1,))
        self.assertEqual(self.dns(second)[0], 401)
        self.assertEqual(self.forwarded, [])

    def test_moderation_quota_and_private_warning_history(self):
        key = self.issue("Пример", 1)
        self.assertEqual(self.dns(key)[0], 200)
        self.assertEqual(self.dns(key)[0], 429)
        _, rows = self.request("GET", "/api/subscriptions", self.password)
        row = rows[0]
        self.assertEqual((row["usage_today"], row["requests"], row["received_bytes"], row["sent_bytes"]),
                         (1, 1, len(QUERY), len(QUERY)))
        self.assertGreater(row["last_seen"], 0)
        path = "/api/subscriptions/" + row["id"]
        self.assertEqual(self.request("POST", path + "/warn", key, {"reason": "private"})[0], 403)
        self.assertEqual(self.request("POST", path + "/warn", self.password, {"reason": "Лимит"}), (204, b""))
        self.assertEqual(self.request("GET", path + "/warnings", key)[0], 403)
        _, warnings = self.request("GET", path + "/warnings", self.password)
        self.assertEqual(warnings[0]["reason"], "Лимит")
        self.assertGreater(warnings[0]["created"], 0)
        self.assertEqual(self.request("POST", path + "/block", self.password, {})[0], 204)
        self.assertEqual(self.dns(key)[0], 403)
        self.assertEqual(self.request("POST", path + "/quota", self.password, {"quota": 2})[0], 204)
        self.assertEqual(self.request("POST", path + "/unblock", self.password, {})[0], 204)
        self.assertEqual(self.dns(key)[0], 200)
        self.assertEqual(self.dns(key)[0], 429)
        self.server.store.query("UPDATE subscriptions SET usage_day=usage_day-1")
        self.assertEqual(self.dns(key)[0], 200)
        new_key = self.issue("Пример")
        self.assertEqual(self.dns(key)[0], 401)
        self.assertEqual(self.dns(new_key)[0], 200)
        _, rows = self.request("GET", "/api/subscriptions", self.password)
        self.assertEqual(rows[0]["warning_count"], 1)

    def test_legacy_database_upgrades_without_revoking_keys(self):
        import sqlite3
        database = self.server.store.path.parent / "old.sqlite"
        credential = secrets.token_urlsafe(32)
        with sqlite3.connect(database) as db:
            db.execute("""CREATE TABLE subscriptions (id TEXT PRIMARY KEY, username TEXT UNIQUE,
                password_hash BLOB, expires INTEGER, revoked INTEGER)""")
            db.execute("INSERT INTO subscriptions VALUES (?, ?, ?, ?, 0)",
                       ("old", "legacy", digest(credential), int(time.time()) + 900))
        reopened = Store(database)
        self.assertEqual(reopened.verify("legacy." + credential)["id"], "old")
        self.assertEqual(reopened.list()[0]["requests"], 0)
