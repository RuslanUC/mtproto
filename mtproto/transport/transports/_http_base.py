from abc import ABC, abstractmethod

from mtproto.enums import TransportType
from .base_transport import BaseTransport


class BaseHttpTransport(BaseTransport, ABC):
    SUPPORTS_OBFUSCATION = False
    TYPE = TransportType.HTTP

    __slots__ = ()

    @abstractmethod
    def set_host(self, value: str) -> None:
        ...

    @abstractmethod
    def set_keepalive(self, value: bool) -> None:
        ...

    @abstractmethod
    def set_require_cors(self, value: bool) -> None:
        ...