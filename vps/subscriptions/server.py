"""Keenetic Pilot DNS subscriptions. Serve directly with TLS or behind an HTTPS proxy."""

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import ssl
import time
from threading import BoundedSemaphore
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parent
DNS_MEDIA = "application/dns-message"
MAX_DNS = 65535
USERNAME = re.compile(r"[a-zA-Z0-9_.-]{1,48}")
PASSWORD = re.compile(r"[a-zA-Z0-9_-]{43}")


def digest(value):
    return hashlib.sha256(value.encode("ascii")).digest()


class Store:
    def __init__(self, path):
        self.path = path
        self.query("""CREATE TABLE IF NOT EXISTS subscriptions (
            id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE,
            password_hash BLOB NOT NULL, expires INTEGER NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0
        )""")

    def query(self, sql, parameters=()):
        db = sqlite3.connect(self.path)
        try:
            db.row_factory = sqlite3.Row
            with db:
                return db.execute(sql, parameters).fetchall()
        finally:
            db.close()

    def issue(self, username, days):
        if not isinstance(username, str) or not USERNAME.fullmatch(username) or username == "admin":
            raise ValueError("Недопустимый логин")
        if type(days) is not int or not 1 <= days <= 365:
            raise ValueError("Срок должен составлять от 1 до 365 дней")
        password = secrets.token_urlsafe(32)
        identifier = secrets.token_hex(16)
        expires = int(time.time()) + days * 86400
        self.query("""INSERT INTO subscriptions VALUES (?, ?, ?, ?, 0)
            ON CONFLICT(username) DO UPDATE SET id=excluded.id,
            password_hash=excluded.password_hash, expires=excluded.expires, revoked=0""",
            (identifier, username, digest(password), expires))
        return {"username": username, "password": password, "expires": expires}

    def verify(self, username, password):
        rows = self.query("""SELECT password_hash, expires FROM subscriptions
            WHERE username=? AND revoked=0 AND expires>?""", (username, int(time.time())))
        expected = rows[0]["password_hash"] if rows else bytes(32)
        if hmac.compare_digest(digest(password), expected) and rows:
            return rows[0]["expires"]
        return None

    def list(self):
        return [dict(row) for row in self.query(
            "SELECT id, username, expires, revoked FROM subscriptions ORDER BY username")]

    def revoke(self, identifier):
        return bool(self.query(
            "UPDATE subscriptions SET revoked=1 WHERE id=? AND revoked=0 RETURNING id",
            (identifier,)))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def upstream_resolver(url):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.fragment:
        raise ValueError("Укажите HTTPS-адрес внешнего резолвера")
    opener = build_opener(ProxyHandler({}), NoRedirect())

    def resolve(query):
        request = Request(url, data=query, headers={"Content-Type": DNS_MEDIA, "Accept": DNS_MEDIA})
        with opener.open(request, timeout=4) as response:
            result = response.read(MAX_DNS + 1)
            if (response.status != 200 or response.headers.get_content_type() != DNS_MEDIA
                    or not 12 <= len(result) <= MAX_DNS or not result[2] & 0x80):
                raise ValueError("Invalid DNS response")
            return result

    return resolve


class RequestError(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message


class SubscriptionServer(ThreadingHTTPServer):
    def __init__(self, *args, **kwargs):
        self.slots = BoundedSemaphore(32)
        self.tls = None
        super().__init__(*args, **kwargs)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            request.settimeout(8)
            if self.tls:
                try:
                    request = self.tls.wrap_socket(request, server_side=True)
                except (OSError, ValueError):
                    self.shutdown_request(request)
                    return
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


class Portal(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def respond(self, status, data, media="application/json; charset=utf-8"):
        body = json.dumps(data, ensure_ascii=False).encode() if isinstance(data, (dict, list)) else data
        self.send_response(status)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def credentials(self, admin=False):
        header = self.headers.get("Authorization", "")
        scheme, _, credentials = header.partition(" ")
        # The final dot separates the username from the generated password.
        username, _, password = credentials.rpartition(".")
        if scheme != "Bearer" or not USERNAME.fullmatch(username) or not PASSWORD.fullmatch(password):
            raise RequestError(401, "Нужен логин и пароль подписки")
        if username == "admin" and hmac.compare_digest(digest(password), self.server.admin_hash):
            if self.path == "/dns-query":
                raise RequestError(403, "Для DNS нужен пользовательский ключ")
            return username, None
        expires = self.server.store.verify(username, password)
        if expires is None:
            raise RequestError(401, "Доступ недействителен или истёк")
        if admin:
            raise RequestError(403, "Требуется ключ администратора")
        return username, expires

    def body(self, media, maximum):
        if self.headers.get_content_type() != media:
            raise RequestError(415, "Неверный тип данных")
        raw_size = self.headers.get("Content-Length", "")
        if not raw_size.isascii() or not raw_size.isdecimal() or len(raw_size) > 6:
            raise RequestError(411, "Укажите размер запроса")
        size = int(raw_size)
        if not 1 <= size <= maximum:
            raise RequestError(413, "Недопустимый размер запроса")
        body = self.rfile.read(size)
        if len(body) != size:
            raise RequestError(400, "Неполный запрос")
        return body

    def dispatch(self):
        if self.command == "GET":
            if self.path in {"/", "/portal.js", "/portal.css"}:
                file, media = {
                    "/": ("portal.html", "text/html; charset=utf-8"),
                    "/portal.js": ("portal.js", "text/javascript; charset=utf-8"),
                    "/portal.css": ("portal.css", "text/css; charset=utf-8"),
                }[self.path]
                return self.respond(200, (ROOT / file).read_bytes(), media)
            if self.path == "/api/access":
                username, expires = self.credentials()
                if username == "admin":
                    return self.respond(200, {"role": "admin", "server": self.server.name})
                return self.respond(200, {"role": "subscriber", "username": username,
                                          "expires": expires, "service": "DoH"})
            if self.path == "/api/subscriptions":
                self.credentials(admin=True)
                return self.respond(200, self.server.store.list())
        elif self.command == "POST":
            if self.path == "/api/subscriptions":
                self.credentials(admin=True)
                data = json.loads(self.body("application/json", 1024))
                if not isinstance(data, dict):
                    raise RequestError(400, "Ожидается объект")
                return self.respond(201, self.server.store.issue(data.get("username"), data.get("days")))
            if self.path == "/dns-query":
                self.credentials()
                query = self.body(DNS_MEDIA, MAX_DNS)
                if len(query) < 17 or query[2] & 0xF8 or query[4:6] != b"\x00\x01":
                    raise RequestError(400, "Некорректный DNS-запрос")
                try:
                    result = self.server.resolve(query)
                except (OSError, URLError, ValueError):
                    raise RequestError(502, "Внешний резолвер недоступен") from None
                return self.respond(200, result, DNS_MEDIA)
        elif self.command == "DELETE" and re.fullmatch(r"/api/subscriptions/[0-9a-f]{32}", self.path):
            self.credentials(admin=True)
            if self.server.store.revoke(self.path.rsplit("/", 1)[1]):
                return self.respond(204, b"")
        raise RequestError(404, "Раздел не найден")

    def handle_request(self):
        try:
            self.dispatch()
        except RequestError as exc:
            self.respond(exc.status, {"error": exc.message})
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.respond(400, {"error": "Некорректный JSON"})
        except ValueError as exc:
            self.respond(400, {"error": str(exc)})
        except (OSError, sqlite3.Error):
            try:
                self.respond(503, {"error": "Служба временно недоступна"})
            except OSError:
                pass

    do_GET = do_POST = do_DELETE = handle_request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate-password", action="store_true")
    parser.add_argument("--admin-file", type=Path)
    parser.add_argument("--database", type=Path, default=Path("subscriptions.sqlite"))
    parser.add_argument("--name", default="Pilot DNS")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8089)
    parser.add_argument("--cert")
    parser.add_argument("--tls-key")
    parser.add_argument("--upstream", default="https://cloudflare-dns.com/dns-query")
    args = parser.parse_args()
    if args.generate_password:
        print(secrets.token_urlsafe(32))
        return
    if not args.admin_file or args.admin_file.stat().st_mode & 0o077:
        parser.error("Укажите --admin-file с правами 600")
    if bool(args.cert) != bool(args.tls_key) or (not args.cert and args.bind != "127.0.0.1"):
        parser.error("Для внешнего адреса нужен TLS")
    password = args.admin_file.read_text().strip()
    if not PASSWORD.fullmatch(password):
        parser.error("Используйте пароль, созданный через --generate-password")
    os.umask(0o077)
    with SubscriptionServer((args.bind, args.port), Portal) as server:
        server.name = args.name
        server.admin_hash = digest(password)
        server.store = Store(args.database)
        server.resolve = upstream_resolver(args.upstream)
        if args.cert:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(args.cert, args.tls_key)
            server.tls = context
        server.serve_forever()


if __name__ == "__main__":
    main()
