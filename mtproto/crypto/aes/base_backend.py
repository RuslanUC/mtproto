from abc import ABC, abstractmethod


class BaseCryptoBackend(ABC):
    @staticmethod
    @abstractmethod
    def ctr256_encrypt(data: bytes, key: bytes, iv: bytearray, state: bytearray) -> bytes:
        ...

    @staticmethod
    @abstractmethod
    def ctr256_decrypt(data: bytes, key: bytes, iv: bytearray, state: bytearray) -> bytes:
        ...

    @staticmethod
    @abstractmethod
    def ige256_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
        ...

    @staticmethod
    @abstractmethod
    def ige256_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
        ...
