from __future__ import annotations

from ._http_base import BaseHttpTransport
from .. import RxBuffer, TxBuffer
from ..packets import BasePacket
from ... import ConnectionRole
from ...enums import TransportEvent

_ERROR = RuntimeError("h11 is required for http transport")


class HttpTransport(BaseHttpTransport):
    __slots__ = ()

    def __init__(
            self,
            role: ConnectionRole,
            rx_buffer: RxBuffer,
            tx_buffer: TxBuffer,
            max_packet_size: int = 1024 * 1024,
    ) -> None:
        super().__init__(role, rx_buffer, tx_buffer, max_packet_size)
        raise _ERROR

    def write(self, packet: BasePacket) -> None:
        raise _ERROR

    def _has_packet(self) -> bool:
        raise _ERROR

    def _read(self) -> BasePacket | TransportEvent | None:
        raise _ERROR

    def ready_read(self) -> bool:
        raise _ERROR

    def ready_write(self) -> bool:
        raise _ERROR

    def set_host(self, value: str) -> None:
        raise _ERROR

    def set_keepalive(self, value: bool) -> None:
        raise _ERROR

    def set_require_cors(self, value: bool) -> None:
        raise _ERROR
