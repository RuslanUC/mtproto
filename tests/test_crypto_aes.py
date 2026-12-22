from os import urandom

import pytest

from mtproto.crypto.aes import TgcryptoCryptoBackend, PyaesCryptoBackend


@pytest.mark.parametrize("length", [16, 32, 64, 20])
def test_pyaes_ctr_matches_tgcrypto(length: int) -> None:
    data = urandom(length)
    key = urandom(32)
    iv = bytearray(urandom(16))
    state = bytearray(1)

    expected = TgcryptoCryptoBackend.ctr256_encrypt(data, key, bytearray(iv), bytearray(state))
    got = PyaesCryptoBackend.ctr256_encrypt(data, key, bytearray(iv), bytearray(state))

    assert got == expected
    assert got != data


def test_pyaes_ctr_state_is_shared_between_calls() -> None:
    key = urandom(32)
    iv = bytearray(urandom(16))
    state = bytearray(1)

    first = urandom(16)
    second = urandom(16)

    tgcrypto_iv = bytearray(iv)
    tgcrypto_state = bytearray(state)
    expected = (
        TgcryptoCryptoBackend.ctr256_encrypt(first, key, tgcrypto_iv, tgcrypto_state)
        + TgcryptoCryptoBackend.ctr256_encrypt(second, key, tgcrypto_iv, tgcrypto_state)
    )

    pyaes_iv = bytearray(iv)
    pyaes_state = bytearray(state)
    got = (
        PyaesCryptoBackend.ctr256_encrypt(first, key, pyaes_iv, pyaes_state)
        + PyaesCryptoBackend.ctr256_encrypt(second, key, pyaes_iv, pyaes_state)
    )

    assert got == expected