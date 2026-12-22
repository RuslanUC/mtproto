from __future__ import annotations

import logging

import wsproto
from wsproto.events import Request, BytesMessage, AcceptConnection, CloseConnection

from mtproto import ConnectionRole
from mtproto.crypto import BaseCryptoBackend, DEFAULT_BACKEND
from mtproto.enums import TransportEvent, TransportType
from mtproto.transport import transports
from ._ws_base import BaseWsTransport
from .base_transport import TcpTransport, BaseTransport
from .. import RxBuffer, TxBuffer
from ..packets import BasePacket

_CORS_HEADERS = [
    (b"Access-Control-Allow-Origin", b"*"),
    (b"Access-Control-Allow-Methods", b"POST, OPTIONS"),
    (b"Access-Control-Allow-Headers", b"origin, content-type"),
    (b"Access-Control-Max-Age", b"1728000"),
]

log = logging.getLogger(__name__)


class WsTransport(BaseWsTransport):
    SUPPORTS_OBFUSCATION = False
    TYPE = TransportType.WEBSOCKET

    __slots__ = ("_conn", "_raw", "_raw_rx", "_raw_tx",)

    def __init__(
            self,
            role: ConnectionRole,
            rx_buffer: RxBuffer,
            tx_buffer: TxBuffer,
            max_packet_size: int = 1024 * 1024,
            crypto_backend: type[BaseCryptoBackend] = DEFAULT_BACKEND,
    ) -> None:
        super().__init__(role, rx_buffer, tx_buffer, max_packet_size, crypto_backend)

        self._conn: wsproto.WSConnection | None = None
        self._raw: TcpTransport | None = None
        self._raw_rx = RxBuffer(crypto_backend=crypto_backend)
        self._raw_tx = TxBuffer(crypto_backend=crypto_backend)

    def _write_maybe(self) -> None:
        if self._conn is None:
            raise RuntimeError("self._conn is None")

        log.debug(f"Wsproto state is {self._conn.state}")
        if self._conn.state is not wsproto.ConnectionState.OPEN:
            return

        if self._raw_tx:
            data = self._raw_tx.get_data()
            self.tx_buffer.write(self._conn.send(BytesMessage(data=data)))
            log.debug(f"Wrote {len(data)} bytes")

    def read(self) -> BasePacket | TransportEvent | None:
        if self._conn is None and self.our_role is ConnectionRole.CLIENT:
            raise RuntimeError("Unreachable, probably")
        elif self._conn is None and self.our_role is ConnectionRole.SERVER:
            self._conn = wsproto.WSConnection(wsproto.ConnectionType.SERVER)

        if self._conn is None:
            raise RuntimeError("self._conn is None")

        if self.rx_buffer:
            self._conn.receive_data(self.rx_buffer.readall())

        return super().read()

    def _read(self) -> BasePacket | TransportEvent | None:
        if self._conn is None:
            raise RuntimeError("self._conn is None")

        self._write_maybe()

        for event in self._conn.events():
            log.debug(f"Got wsproto event {event}")
            log.debug(f"Wsproto state is {self._conn.state}")
            if isinstance(event, BytesMessage):
                self._raw_rx.data_received(event.data)
            elif isinstance(event, CloseConnection):
                return TransportEvent.DISCONNECT
            elif self.our_role is ConnectionRole.CLIENT and isinstance(event, AcceptConnection):
                self._write_maybe()
            elif self.our_role is ConnectionRole.SERVER and isinstance(event, Request):
                if "binary" not in event.subprotocols:
                    self.tx_buffer.write(self._conn.send(CloseConnection(code=1000)))
                    return TransportEvent.DISCONNECT
                target = event.target.rpartition("/")[2].removesuffix("_test")
                if not target.startswith("api"):
                    self.tx_buffer.write(self._conn.send(CloseConnection(code=1000)))
                    return TransportEvent.DISCONNECT
                if "w" not in target[-2:]:
                    self.tx_buffer.write(self._conn.send(CloseConnection(code=1000)))
                    return TransportEvent.DISCONNECT
                self.tx_buffer.write(self._conn.send(AcceptConnection(subprotocol="binary")))
            else:
                log.warning(f"Got unknown event: {event!r}")

        self._write_maybe()

        if self.our_role is ConnectionRole.SERVER and self._raw is None:
            self._raw = BaseTransport.from_buffer(self._raw_rx, self._raw_tx, self.crypto_backend, _only_tcp=True)
            if self._raw is not None and not self._raw.is_obfuscated:
                self.tx_buffer.write(self._conn.send(CloseConnection(code=1000)))
                return TransportEvent.DISCONNECT
        if self._raw is not None:
            return self._raw.read()

        return None

    def write(self, packet: BasePacket) -> None:
        if self._conn is None and self.our_role is ConnectionRole.CLIENT:
            self._conn = conn = wsproto.WSConnection(wsproto.ConnectionType.CLIENT)
            to_write = conn.send(Request(host="127.0.0.1", target="/apiws", subprotocols=["binary"]))
            self.tx_buffer.write(to_write)
            self._raw = BaseTransport.new(
                self._raw_tx, self._raw_rx, transports.AbridgedTransport, True, self.crypto_backend,
            )
        elif self._conn is None and self.our_role is ConnectionRole.SERVER:
            raise RuntimeError

        if self._raw is None:
            raise RuntimeError("self._raw is None")

        self._raw.write(packet)
        self._write_maybe()

    def _has_packet(self) -> bool:
        return self.peek() is not None

    def ready_read(self) -> bool:
        if self._conn is None:
            return self.our_role is ConnectionRole.SERVER
        return True

    def ready_write(self) -> bool:
        return True
