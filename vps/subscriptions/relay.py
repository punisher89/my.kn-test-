"""Local Entware DNS relay for a Pilot DoH subscription."""

import argparse
import json
from pathlib import Path
import socketserver
import struct
from threading import BoundedSemaphore, Thread
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from server import DNS_MEDIA, MAX_DNS, NoRedirect, ACCESS_KEY, PASSWORD, USERNAME


def resolver(config):
    endpoint = config["endpoint"]
    endpoint_parts = urlsplit(endpoint)
    if (endpoint_parts.scheme != "https" or not endpoint_parts.hostname
            or endpoint_parts.username is not None or endpoint_parts.query
            or endpoint_parts.fragment or endpoint_parts.path != "/dns-query"):
        raise ValueError("Нужен HTTPS-адрес Pilot с путём /dns-query")
    key = config.get("key")
    if key is None:
        username, password = config["username"], config["password"]
        if username == "admin" or not USERNAME.fullmatch(username) or not PASSWORD.fullmatch(password):
            raise ValueError("Нужен личный ключ подписки")
        key = username + "." + password
    elif not ACCESS_KEY.fullmatch(key):
        raise ValueError("Нужен личный ключ подписки")
    authorization = "Bearer " + key
    opener = build_opener(ProxyHandler({}), NoRedirect())

    def resolve(query):
        if len(query) < 17 or query[2] & 0xF8 or query[4:6] != b"\x00\x01":
            return None
        request = Request(endpoint, data=query, headers={
            "Content-Type": DNS_MEDIA, "Accept": DNS_MEDIA, "Authorization": authorization,
        })
        try:
            with opener.open(request, timeout=5) as response:
                result = response.read(MAX_DNS + 1)
                if (response.headers.get_content_type() == DNS_MEDIA
                        and 12 <= len(result) <= MAX_DNS
                        and result[:2] == query[:2] and result[2] & 0x80):
                    return result
        except (OSError, ValueError):
            pass
        return None

    return resolve


class LimitedRequests(socketserver.ThreadingMixIn):
    daemon_threads = True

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
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


class UDPServer(LimitedRequests, socketserver.UDPServer):
    max_packet_size = MAX_DNS


class TCPServer(LimitedRequests, socketserver.TCPServer):
    allow_reuse_address = True


def udp_result(query, result):
    if len(result) <= 512:
        return result
    # Return a truncated response with the original question so clients can retry over TCP.
    end = 12
    while end < min(len(query), 267):
        length = query[end]
        end += 1
        if length == 0:
            if end + 4 <= len(query):
                return result[:2] + bytes([result[2] | 0x02]) + result[3:4] + b"\x00\x01" + bytes(6) + query[12:end+4]
            break
        if length > 63:
            break
        end += length
    return None


class UDPQuery(socketserver.BaseRequestHandler):
    def handle(self):
        query, socket = self.request
        result = self.server.resolve(query)
        if result:
            result = udp_result(query, result)
            if result:
                socket.sendto(result, self.client_address)


class TCPQuery(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        while size_header := self.rfile.read(2):
            if len(size_header) != 2:
                return
            size, = struct.unpack(">H", size_header)
            query = self.rfile.read(size)
            if len(query) != size:
                return
            result = self.server.resolve(query)
            if result is None:
                return
            self.wfile.write(struct.pack(">H", len(result)) + result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credentials", required=True, type=Path)
    parser.add_argument("--port", default=5355, type=int)
    args = parser.parse_args()
    if args.credentials.stat().st_mode & 0o077:
        parser.error("Закройте доступ к файлу учётных данных, например chmod 600")
    try:
        resolve = resolver(json.loads(args.credentials.read_text()))
    except (KeyError, TypeError, ValueError):
        parser.error("Проверьте HTTPS-адрес и личный ключ подписки в JSON")
    address = ("127.0.0.1", args.port)
    slots = BoundedSemaphore(16)
    with UDPServer(address, UDPQuery) as udp, TCPServer(address, TCPQuery) as tcp:
        for listener in (udp, tcp):
            listener.resolve = resolve
            listener.slots = slots
        worker = Thread(target=udp.serve_forever, daemon=True)
        worker.start()
        try:
            tcp.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            udp.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
