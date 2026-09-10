from abc import ABC

from mtproto.enums import TransportType
from .base_transport import BaseTransport


class BaseHttpTransport(BaseTransport, ABC):
    SUPPORTS_OBFUSCATION = False
    TYPE = TransportType.HTTP

    __slots__ = ()
