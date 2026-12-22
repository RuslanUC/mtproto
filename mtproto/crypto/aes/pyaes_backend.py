import pyaes

from .base_backend import BaseCryptoBackend


# https://github.com/pyrogram/pyrogram/blob/39694a29497aee87d6ee91155e9b7570b7849aa9/pyrogram/crypto/aes.py#L105
def ctr(data: bytes, key: bytes, iv: bytearray, state: bytearray) -> bytes:
    cipher = pyaes.AES(key)

    out = bytearray(data)
    chunk = cipher.encrypt(iv)

    for i in range(0, len(data), 16):
        for j in range(min(len(data) - i, 16)):
            out[i + j] ^= chunk[state[0]]

            state[0] += 1

            if state[0] >= 16:
                state[0] = 0

            if state[0] == 0:
                for k in range(15, -1, -1):
                    try:
                        iv[k] += 1
                        break
                    except ValueError:
                        iv[k] = 0

                chunk = cipher.encrypt(iv)

    return out


def xor(a: bytes, b: bytes) -> bytes:
    return int.to_bytes(int.from_bytes(a, "big") ^ int.from_bytes(b, "big"), len(a), "big")


# https://github.com/pyrogram/pyrogram/blob/39694a29497aee87d6ee91155e9b7570b7849aa9/pyrogram/crypto/aes.py#L85
def ige(data: bytes, key: bytes, iv: bytes, encrypt: bool) -> bytes:
    cipher = pyaes.AES(key)

    iv_1 = iv[:16]
    iv_2 = iv[16:]

    data = [data[i: i + 16] for i in range(0, len(data), 16)]

    if encrypt:
        for i, chunk in enumerate(data):
            iv_1 = data[i] = xor(cipher.encrypt(xor(chunk, iv_1)), iv_2)
            iv_2 = chunk
    else:
        for i, chunk in enumerate(data):
            iv_2 = data[i] = xor(cipher.decrypt(xor(chunk, iv_2)), iv_1)
            iv_1 = chunk

    return b"".join(data)


class PyaesCryptoBackend(BaseCryptoBackend):
    @staticmethod
    def ctr256_encrypt(data: bytes, key: bytes, iv: bytearray, state: bytearray) -> bytes:
        return ctr(data, key, iv, state)

    @staticmethod
    def ctr256_decrypt(data: bytes, key: bytes, iv: bytearray, state: bytearray) -> bytes:
        return ctr(data, key, iv, state)

    @staticmethod
    def ige256_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
        return ige(data, key, iv, True)

    @staticmethod
    def ige256_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
        return ige(data, key, iv, False)
