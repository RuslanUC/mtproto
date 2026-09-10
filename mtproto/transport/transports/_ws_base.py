from abc import ABC

from mtproto.enums import TransportType
from .base_transport import BaseTransport


class BaseWsTransport(BaseTransport, ABC):
    SUPPORTS_OBFUSCATION = False
    TYPE = TransportType.WEBSOCKET

    __slots__ = ()
