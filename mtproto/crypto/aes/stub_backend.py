from typing import NoReturn

from .base_backend import BaseCryptoBackend


def _no_crypto_library() -> NoReturn:
    raise RuntimeError(
        "To use obfuscated transports and mtproto messages encryption/decryption, "
        "you need to install either pyaes or tgcrypto."
    )


class StubCryptoBackend(BaseCryptoBackend):
    @staticmethod
    def ctr256_encrypt(data: bytes, key: bytes, iv: bytearray, state: bytearray) -> bytes:
        _no_crypto_library()

    @staticmethod
    def ctr256_decrypt(data: bytes, key: bytes, iv: bytearray, state: bytearray) -> bytes:
        _no_crypto_library()

    @staticmethod
    def ige256_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
        _no_crypto_library()

    @staticmethod
    def ige256_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
        _no_crypto_library()
