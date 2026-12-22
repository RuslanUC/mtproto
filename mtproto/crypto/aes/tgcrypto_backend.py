import tgcrypto

from .base_backend import BaseCryptoBackend


class TgcryptoCryptoBackend(BaseCryptoBackend):
    @staticmethod
    def ctr256_encrypt(data: bytes, key: bytes, iv: bytearray, state: bytearray) -> bytes:
        return tgcrypto.ctr256_encrypt(data, key, iv, state)

    @staticmethod
    def ctr256_decrypt(data: bytes, key: bytes, iv: bytearray, state: bytearray) -> bytes:
        return tgcrypto.ctr256_decrypt(data, key, iv, state)

    @staticmethod
    def ige256_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
        return tgcrypto.ige256_encrypt(data, key, iv)

    @staticmethod
    def ige256_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
        return tgcrypto.ige256_decrypt(data, key, iv)
