"""Keenetic Pilot DNS subscriptions. Serve directly with TLS or behind an HTTPS proxy."""

import argparse
from collections import deque
from contextlib import closing
from getpass import getpass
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
from threading import BoundedSemaphore, Lock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parent
DNS_MEDIA = "application/dns-message"
MAX_DNS = 65535
USERNAME = re.compile(r"[a-zA-Z0-9_.-]{1,48}")
PASSWORD = re.compile(r"[a-zA-Z0-9_-]{43}")

ACCESS_KEY = re.compile(r"kp_[a-zA-Z0-9_-]{43}")
ADMIN_SESSION = re.compile(r"session\.[a-zA-Z0-9_-]{43}")


def password_digest(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600_000)


def read_admin_login(path):
    if path.stat().st_mode & 0o077:
        raise ValueError("Файл логина администратора должен иметь права 600")
    data = json.loads(path.read_text())
    username = data["username"]
    salt, verifier = bytes.fromhex(data["salt"]), bytes.fromhex(data["pbkdf2_sha256"])
    if not USERNAME.fullmatch(username) or len(salt) != 16 or len(verifier) != 32:
        raise ValueError("Неверный формат файла логина администратора")
    return username, salt, verifier


def create_admin_login(path, username):
    if not USERNAME.fullmatch(username):
        raise ValueError("Логин должен содержать от 1 до 48 латинских букв, цифр или символов _ . -")
    password = getpass("Новый пароль администратора (минимум 12 символов): ")
    if not 12 <= len(password) <= 128 or password != getpass("Повторите пароль: "):
        raise ValueError("Пароли должны совпадать и содержать от 12 до 128 символов")
    salt = secrets.token_bytes(16)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as file:
        json.dump({"username": username, "salt": salt.hex(),
                   "pbkdf2_sha256": password_digest(password, salt).hex()}, file)


def digest(value):
    return hashlib.sha256(value.encode("ascii")).digest()


class Store:
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS subscriptions (
                id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE,
                password_hash BLOB NOT NULL, expires INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0
            )""")
            columns = {row[1] for row in db.execute("PRAGMA table_info(subscriptions)")}
            for name in ("blocked", "quota", "usage_day", "usage_today",
                         "requests", "received_bytes", "sent_bytes", "last_seen"):
                if name not in columns:
                    db.execute(f"ALTER TABLE subscriptions ADD COLUMN {name} INTEGER NOT NULL DEFAULT 0")
            db.execute("CREATE INDEX IF NOT EXISTS subscriptions_secret ON subscriptions(password_hash)")
            db.execute("""CREATE TABLE IF NOT EXISTS warnings (
                id INTEGER PRIMARY KEY, username TEXT NOT NULL, reason TEXT NOT NULL,
                created INTEGER NOT NULL
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS warnings_user ON warnings(username, id)")

    def query(self, sql, parameters=()):
        db = sqlite3.connect(self.path)
        try:
            db.row_factory = sqlite3.Row
            with db:
                return db.execute(sql, parameters).fetchall()
        finally:
            db.close()

    def issue(self, label, days, quota=0):
        if not isinstance(label, str) or not 1 <= len(label.strip()) <= 48 or not label.isprintable():
            raise ValueError("Укажите название ключа длиной от 1 до 48 символов")
        label = label.strip()
        if type(days) is not int or not 1 <= days <= 365:
            raise ValueError("Срок должен составлять от 1 до 365 дней")
        self.validate_quota(quota)
        key = "kp_" + secrets.token_urlsafe(32)
        identifier = secrets.token_hex(16)
        expires = int(time.time()) + days * 86400
        self.query("""INSERT INTO subscriptions (id, username, password_hash, expires, quota)
            VALUES (?, ?, ?, ?, ?) ON CONFLICT(username) DO UPDATE SET
            id=excluded.id, password_hash=excluded.password_hash, expires=excluded.expires,
            quota=excluded.quota, revoked=0""",
            (identifier, label, digest(key), expires, quota))
        return {"label": label, "key": key, "expires": expires}

    @staticmethod
    def validate_quota(quota):
        if type(quota) is not int or not 0 <= quota <= 1000000:
            raise ValueError("Лимит должен составлять от 0 до 1 000 000 запросов")

    def verify(self, credential):
        if ACCESS_KEY.fullmatch(credential):
            rows = self.query("""SELECT id, username, expires, blocked FROM subscriptions
                WHERE password_hash=? AND revoked=0 AND expires>?""",
                (digest(credential), int(time.time())))
        else:
            label, _, secret = credential.rpartition(".")
            if not USERNAME.fullmatch(label) or not PASSWORD.fullmatch(secret):
                return None
            rows = self.query("""SELECT id, username, expires, blocked FROM subscriptions
                WHERE username=? AND password_hash=? AND revoked=0 AND expires>?""",
                (label, digest(secret), int(time.time())))
        return rows[0] if rows else None

    def list(self):
        day = int(time.time()) // 86400
        return [dict(row) for row in self.query("""SELECT id, username AS label, expires, revoked, blocked,
            quota, requests, received_bytes, sent_bytes, last_seen,
            CASE WHEN usage_day=? THEN usage_today ELSE 0 END AS usage_today,
            (SELECT COUNT(*) FROM warnings w WHERE w.username=s.username) AS warning_count
            FROM subscriptions s ORDER BY username""", (day,))]

    def consume(self, identifier, size):
        now = int(time.time())
        day = now // 86400
        return bool(self.query("""UPDATE subscriptions SET
            usage_today=CASE WHEN usage_day=? THEN usage_today+1 ELSE 1 END,
            usage_day=?, requests=requests+1, received_bytes=received_bytes+?, last_seen=?
            WHERE id=? AND revoked=0 AND blocked=0 AND expires>? AND
            (quota=0 OR usage_day<>? OR usage_today<quota) RETURNING id""",
            (day, day, size, now, identifier, now, day)))

    def record_response(self, identifier, size):
        return bool(self.query("""UPDATE subscriptions SET sent_bytes=sent_bytes+?
            WHERE id=? AND revoked=0 AND blocked=0 AND expires>? RETURNING id""",
            (size, identifier, int(time.time()))))

    def revoke(self, identifier):
        return bool(self.query(
            "UPDATE subscriptions SET revoked=1 WHERE id=? AND revoked=0 RETURNING id",
            (identifier,)))

    def moderate(self, identifier, action, data):
        if action == "renew":
            days = data.get("days")
            if type(days) is not int or not 1 <= days <= 365:
                raise ValueError("Срок должен составлять от 1 до 365 дней")
            expires = int(time.time()) + days * 86400
            return bool(self.query("UPDATE subscriptions SET expires=? WHERE id=? AND revoked=0 RETURNING id",
                                   (expires, identifier)))
        if action == "quota":
            self.validate_quota(data.get("quota"))
            return bool(self.query("UPDATE subscriptions SET quota=? WHERE id=? RETURNING id",
                                   (data["quota"], identifier)))
        if action in {"block", "unblock"}:
            return bool(self.query("UPDATE subscriptions SET blocked=? WHERE id=? RETURNING id",
                                   (int(action == "block"), identifier)))
        reason = data.get("reason")
        if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 300 or not reason.isprintable():
            raise ValueError("Укажите причину предупреждения длиной от 1 до 300 символов")
        return bool(self.query("""INSERT INTO warnings (username, reason, created)
            SELECT username, ?, ? FROM subscriptions WHERE id=? RETURNING id""",
            (reason.strip(), int(time.time()), identifier)))

    def warnings(self, identifier):
        return [dict(row) for row in self.query("""SELECT reason, created FROM warnings
            WHERE username=(SELECT username FROM subscriptions WHERE id=?)
            ORDER BY id DESC LIMIT 50""", (identifier,))]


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
        self.admin_login = None
        self.login_lock = Lock()
        self.login_attempts = deque()
        self.admin_sessions = {}
        super().__init__(*args, **kwargs)

    def start_admin_session(self, username, password):
        if self.admin_login is None:
            raise RequestError(404, "Вход по логину ещё не настроен на VPS")
        now = time.monotonic()
        with self.login_lock:
            while self.login_attempts and now - self.login_attempts[0] >= 60:
                self.login_attempts.popleft()
            if len(self.login_attempts) >= 10:
                raise RequestError(429, "Слишком много попыток. Повторите через минуту")
            self.login_attempts.append(now)
        name, salt, verifier = self.admin_login
        valid_password = hmac.compare_digest(password_digest(password, salt), verifier)
        if not valid_password or username != name:
            raise RequestError(401, "Неверный логин или пароль")
        token = "session." + secrets.token_urlsafe(32)
        with self.login_lock:
            self.admin_sessions = {key: end for key, end in self.admin_sessions.items() if end > now}
            if len(self.admin_sessions) >= 64:
                del self.admin_sessions[next(iter(self.admin_sessions))]
            self.admin_sessions[digest(token)] = now + 30 * 60
        return token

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
        if scheme != "Bearer":
            raise RequestError(401, "Нужен ключ доступа")
        admin_key = credentials.removeprefix("admin.")
        session = False
        if ADMIN_SESSION.fullmatch(credentials):
            with self.server.login_lock:
                session = self.server.admin_sessions.get(digest(credentials), 0) > time.monotonic()
        key = (self.server.admin_hash is not None and PASSWORD.fullmatch(admin_key)
               and hmac.compare_digest(digest(admin_key), self.server.admin_hash))
        if session or key:
            if self.path == "/dns-query":
                raise RequestError(403, "Для DNS нужен пользовательский ключ")
            return None
        subscriber = self.server.store.verify(credentials)
        if subscriber is None:
            raise RequestError(401, "Доступ недействителен или истёк")
        if admin or subscriber["blocked"]:
            raise RequestError(403, "Доступ запрещён" if admin else "Ключ заблокирован")
        return subscriber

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
            if self.path in {"/", "/admin", "/portal.js", "/portal.css"}:
                file, media = {
                    "/": ("portal.html", "text/html; charset=utf-8"),
                    "/admin": ("portal.html", "text/html; charset=utf-8"),
                    "/portal.js": ("portal.js", "text/javascript; charset=utf-8"),
                    "/portal.css": ("portal.css", "text/css; charset=utf-8"),
                }[self.path]
                return self.respond(200, (ROOT / file).read_bytes(), media)
            if self.path in {"/api/access", "/api/admin/access"}:
                subscriber = self.credentials(admin=self.path == "/api/admin/access")
                if subscriber is None:
                    return self.respond(200, {"role": "admin", "server": self.server.name})
                return self.respond(200, {"role": "subscriber", "expires": subscriber["expires"], "service": "DoH"})
            if self.path == "/api/subscriptions":
                self.credentials(admin=True)
                return self.respond(200, self.server.store.list())
            match = re.fullmatch(r"/api/subscriptions/([0-9a-f]{32})/warnings", self.path)
            if match:
                self.credentials(admin=True)
                return self.respond(200, self.server.store.warnings(match[1]))
        elif self.command == "POST":
            if self.path == "/api/admin/session":
                data = json.loads(self.body("application/json", 4096))
                username = data.get("username") if isinstance(data, dict) else None
                password = data.get("password") if isinstance(data, dict) else None
                if not isinstance(username, str) or not USERNAME.fullmatch(username) or not isinstance(password, str) or not 1 <= len(password) <= 128:
                    raise RequestError(400, "Укажите логин и пароль")
                return self.respond(200, {"token": self.server.start_admin_session(username, password)})
            match = re.fullmatch(r"/api/subscriptions/([0-9a-f]{32})/(block|unblock|quota|warn|renew)", self.path)
            if match:
                self.credentials(admin=True)
                data = json.loads(self.body("application/json", 4096))
                if not isinstance(data, dict):
                    raise RequestError(400, "Ожидается объект")
                if self.server.store.moderate(match[1], match[2], data):
                    return self.respond(204, b"")
                raise RequestError(404, "Ключ не найден")
            if self.path == "/api/subscriptions":
                self.credentials(admin=True)
                data = json.loads(self.body("application/json", 1024))
                if not isinstance(data, dict):
                    raise RequestError(400, "Ожидается объект")
                return self.respond(201, self.server.store.issue(data.get("label"), data.get("days"), data.get("quota", 0)))
            if self.path == "/dns-query":
                subscriber = self.credentials()
                identifier = subscriber["id"]
                query = self.body(DNS_MEDIA, MAX_DNS)
                if len(query) < 17 or query[2] & 0xF8 or query[4:6] != b"\x00\x01":
                    raise RequestError(400, "Некорректный DNS-запрос")
                if not self.server.store.consume(identifier, len(query)):
                    subscriber = self.credentials()
                    if subscriber["id"] != identifier:
                        raise RequestError(403, "Ключ заменён")
                    raise RequestError(429, "Суточный лимит DNS-запросов исчерпан")
                try:
                    result = self.server.resolve(query)
                except (OSError, URLError, ValueError):
                    raise RequestError(502, "Внешний резолвер недоступен") from None
                if not self.server.store.record_response(identifier, len(result)):
                    raise RequestError(403, "Доступ по ключу остановлен")
                return self.respond(200, result, DNS_MEDIA)
        elif self.command == "DELETE" and self.path == "/api/admin/session":
            token = self.headers.get("Authorization", "").removeprefix("Bearer ")
            if ADMIN_SESSION.fullmatch(token):
                with self.server.login_lock:
                    self.server.admin_sessions.pop(digest(token), None)
            return self.respond(204, b"")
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
    parser.add_argument("--generate-admin-key", "--generate-password", dest="generate_admin_key", action="store_true")
    parser.add_argument("--admin-file", type=Path)
    parser.add_argument("--admin-login-file", type=Path)
    parser.add_argument("--create-admin-login", metavar="USERNAME")
    parser.add_argument("--database", type=Path, default=Path("subscriptions.sqlite"))
    parser.add_argument("--name", default="Pilot DNS")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8089)
    parser.add_argument("--cert")
    parser.add_argument("--tls-key")
    parser.add_argument("--upstream", default="https://cloudflare-dns.com/dns-query")
    args = parser.parse_args()
    if args.generate_admin_key:
        print(secrets.token_urlsafe(32))
        return
    if args.create_admin_login:
        if not args.admin_login_file:
            parser.error("Укажите --admin-login-file")
        try:
            create_admin_login(args.admin_login_file, args.create_admin_login)
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        return
    if not args.admin_file and not args.admin_login_file:
        parser.error("Укажите --admin-login-file или --admin-file")
    if bool(args.cert) != bool(args.tls_key) or (not args.cert and args.bind != "127.0.0.1"):
        parser.error("Для внешнего адреса нужен TLS")
    admin_hash = None
    if args.admin_file:
        if args.admin_file.stat().st_mode & 0o077:
            parser.error("Файл --admin-file должен иметь права 600")
        password = args.admin_file.read_text().strip()
        if not PASSWORD.fullmatch(password):
            parser.error("Создайте ключ администратора через --generate-admin-key")
        admin_hash = digest(password)
    admin_login = None
    if args.admin_login_file:
        try:
            admin_login = read_admin_login(args.admin_login_file)
        except (OSError, ValueError, KeyError, TypeError):
            parser.error("Не удалось прочитать --admin-login-file. Проверьте формат и права 600")
    os.umask(0o077)
    with SubscriptionServer((args.bind, args.port), Portal) as server:
        server.name = args.name
        server.admin_hash = admin_hash
        server.admin_login = admin_login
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
