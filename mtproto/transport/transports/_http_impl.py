from __future__ import annotations

import logging

import h11

from mtproto.enums import ConnectionRole, TransportEvent, TransportType
from ._http_base import BaseHttpTransport
from .. import RxBuffer, TxBuffer
from ..packets import BasePacket, ErrorPacket, MessagePacket
from mtproto.crypto import BaseCryptoBackend, DEFAULT_BACKEND

_CORS_HEADERS = [
    (b"Access-Control-Allow-Origin", b"*"),
    (b"Access-Control-Allow-Methods", b"POST, OPTIONS"),
    (b"Access-Control-Allow-Headers", b"origin, content-type"),
    (b"Access-Control-Max-Age", b"1728000"),
]
_OPTIONS_HEADERS = [
    (b"content-type", b"text/plain"),
    (b"pragma", b"no-cache"),
    (b"cache-control", b"no-store"),
    (b"content-length", b"0"),
]
_OPTIONS_CORS_HEADERS = _OPTIONS_HEADERS + _CORS_HEADERS

log = logging.getLogger(__name__)


class HttpTransport(BaseHttpTransport):
    SUPPORTS_OBFUSCATION = False
    TYPE = TransportType.HTTP

    __slots__ = (
        "_conn", "_need_cors_headers", "_host", "_keep_alive", "_cors_headers", "_data", "_error_code",
        "_pending_response",
    )

    def __init__(
            self,
            role: ConnectionRole,
            rx_buffer: RxBuffer,
            tx_buffer: TxBuffer,
            max_packet_size: int = 1024 * 1024,
            crypto_backend: type[BaseCryptoBackend] = DEFAULT_BACKEND,
    ) -> None:
        super().__init__(role, rx_buffer, tx_buffer, max_packet_size, crypto_backend)

        self._conn: h11.Connection | None = None
        self._need_cors_headers = False
        self._data: bytearray | None = None
        self._error_code: int | None = None

        self._host = b"127.0.0.1"
        self._keep_alive = True
        self._cors_headers = False
        self._pending_response: tuple[int, list[tuple[bytes, bytes]]] | None = None

    def _write_response(self, conn: h11.Connection, status_code: int, headers: list[tuple[bytes, bytes]]) -> None:
        self.tx_buffer.write(conn.send(h11.Response(status_code=status_code, headers=headers)))
        self.tx_buffer.write(conn.send(h11.EndOfMessage()))

    def _read(self) -> BasePacket | TransportEvent | None:
        if self._conn is None:
            self._conn = conn = h11.Connection(
                our_role=h11.SERVER if self.our_role is ConnectionRole.SERVER else h11.CLIENT,
            )
        else:
            conn = self._conn

        if len(self.rx_buffer):
            conn.receive_data(self.rx_buffer.readall())

        while True:
            event = conn.next_event()
            log.debug(f"Got h11 event {event if event in (h11.NEED_DATA, h11.PAUSED) else type(event)}")
            log.debug(f"Our h11 state is {conn.our_state}, theirs is {conn.their_state}")
            if isinstance(event, h11.Data):
                if self._error_code is not None or self._pending_response is not None:
                    continue
                if self._data is None:
                    self._data = bytearray()
                self._data += event.data
                continue
            elif isinstance(event, h11.EndOfMessage):
                if self._pending_response is not None:
                    status_code, headers = self._pending_response
                    self._pending_response = None
                    self._write_response(conn, status_code, headers)
                    if self.our_role is ConnectionRole.SERVER:
                        conn.start_next_cycle()
                    continue
                data, self._data = self._data, None
                if self.our_role is ConnectionRole.CLIENT:
                    log.debug("New h11 cycle")
                    conn.start_next_cycle()
                if self._error_code is not None:
                    error_code, self._error_code = self._error_code, None
                    if error_code is None:
                        raise RuntimeError("Unreachable")
                    return ErrorPacket(error_code)
                if not data:
                    continue
                return MessagePacket.parse(data, crypto_backend=self.crypto_backend)
            elif isinstance(event, h11.Request):
                self._need_cors_headers = b"w" in event.target.rpartition(b"/")[-1]

                if event.method in (b"OPTIONS", b"HEAD"):
                    if event.method == b"OPTIONS":
                        headers = _OPTIONS_CORS_HEADERS if self._need_cors_headers else _OPTIONS_HEADERS
                        self._pending_response = (200, headers)
                    else:
                        self._pending_response = (501, [(b"content-length", b"0")])
                    continue

                for header in event.headers:
                    if header[0] == b"content-length":
                        try:
                            length = int(header[1])
                        except ValueError:
                            log.debug("Invalid \"Content-Length\" header")
                            return TransportEvent.DISCONNECT
                        else:
                            if length > self.max_packet_size:
                                log.debug("Invalid packet length")
                                return TransportEvent.DISCONNECT
                        break
                else:
                    log.debug("\"Content-Length\" header is missing")
                    return TransportEvent.DISCONNECT
                continue
            elif isinstance(event, h11.Response):
                if event.status_code >= 400:
                    self._data = None
                    self._error_code = event.status_code
                continue
            elif isinstance(event, h11.ConnectionClosed):
                return TransportEvent.DISCONNECT
            break

    def write(self, packet: BasePacket) -> None:
        if self._conn is None:
            self._conn = conn = h11.Connection(
                our_role=h11.SERVER if self.our_role is ConnectionRole.SERVER else h11.CLIENT,
            )
        else:
            conn = self._conn

        data = packet.write()

        if self.our_role is ConnectionRole.SERVER:
            is_err = isinstance(packet, ErrorPacket)
            status_code = packet.error_code if isinstance(packet, ErrorPacket) else 200
            headers = [
                (b"connection", b"keep-alive" if self._keep_alive else b"close"),
                (b"content-type", b"application/octet-stream"),
                (b"pragma", b"no-cache"),
                (b"cache-control", b"no-store"),
                (b"Content-Length", str(len(data)).encode("latin1") if not is_err else b"0"),
            ]

            if self._need_cors_headers:
                headers.extend(_CORS_HEADERS)

            if to_write := conn.send(h11.Response(status_code=status_code, headers=headers)):
                self.tx_buffer.write(to_write)
            if to_write := conn.send(h11.Data(data=data if not is_err else b"")):
                self.tx_buffer.write(to_write)
            if to_write := conn.send(h11.EndOfMessage()):
                self.tx_buffer.write(to_write)

            log.debug("New h11 cycle")
            conn.start_next_cycle()
        else:
            headers = [
                (b"host", self._host),
                (b"connection", b"keep-alive" if self._keep_alive else b"close"),
                (b"content-type", b"application/octet-stream"),
                (b"Content-Length", str(len(data)).encode("latin1")),
            ]

            target = b"/api"
            if self._cors_headers:
                target += b"w"

            if to_write := conn.send(h11.Request(method=b"POST", headers=headers, target=target)):
                self.tx_buffer.write(to_write)
            if to_write := conn.send(h11.Data(data=data)):
                self.tx_buffer.write(to_write)
            if to_write := conn.send(h11.EndOfMessage()):
                self.tx_buffer.write(to_write)

    def _has_packet(self) -> bool:
        return self.peek() is not None

    def set_host(self, value: str) -> None:
        self._host = value.encode("latin1")

    def set_keepalive(self, value: bool) -> None:
        self._keep_alive = value

    def set_require_cors(self, value: bool) -> None:
        self._cors_headers = value

    def ready_read(self) -> bool:
        if self._conn is None:
            return self.our_role is ConnectionRole.SERVER
        if self.our_role is ConnectionRole.SERVER:
            return self._conn.our_state is h11.IDLE \
                or (self._conn.our_state is h11.SEND_RESPONSE and self._conn.their_state is h11.SEND_BODY)
        else:
            return self._conn.our_state is h11.DONE and self._conn.their_state is h11.SEND_RESPONSE

    def ready_write(self) -> bool:
        if self._conn is None:
            return self.our_role is ConnectionRole.CLIENT
        log.debug(f"Our h11 state as of ready_write call is {self._conn.our_state}, theirs is {self._conn.their_state}")
        if self.our_role is ConnectionRole.CLIENT:
            return self._conn.our_state is h11.IDLE \
                or (self._conn.our_state is h11.SEND_BODY and self._conn.their_state is h11.SEND_RESPONSE)
        else:
            return self._conn.our_state is h11.SEND_RESPONSE and self._conn.their_state is h11.DONE
