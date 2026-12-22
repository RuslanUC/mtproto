from os import urandom

import pytest as pt

from mtproto import ConnectionRole
from mtproto.crypto import BaseCryptoBackend
from mtproto.crypto.aes import PyaesCryptoBackend, TgcryptoCryptoBackend
from mtproto.transport.packets import DecryptedMessagePacket, EncryptedMessagePacket
from mtproto.utils import Long, Int


enc_parametrize = pt.mark.parametrize("sender_role,v1,crypto_backend", [
    (ConnectionRole.SERVER, True, PyaesCryptoBackend),
    (ConnectionRole.SERVER, True, TgcryptoCryptoBackend),
    (ConnectionRole.SERVER, False, PyaesCryptoBackend),
    (ConnectionRole.SERVER, False, TgcryptoCryptoBackend),
    (ConnectionRole.CLIENT, True, PyaesCryptoBackend),
    (ConnectionRole.CLIENT, True, TgcryptoCryptoBackend),
    (ConnectionRole.CLIENT, False, PyaesCryptoBackend),
    (ConnectionRole.CLIENT, False, TgcryptoCryptoBackend),
])


def _make_encrypted(
        sender_role: ConnectionRole, v1: bool, crypto_backend: type[BaseCryptoBackend], key: bytes,
) -> tuple[DecryptedMessagePacket, EncryptedMessagePacket]:
    decrypted = DecryptedMessagePacket(
        salt=urandom(8),
        session_id=Long.read_bytes(urandom(8)),
        message_id=Long.read_bytes(urandom(8)),
        seq_no=Int.read_bytes(urandom(4)),
        data=urandom(512),
        crypto_backend=crypto_backend,
    )

    return decrypted, decrypted.encrypt(key, sender_role, v1)


@enc_parametrize
def test_encrypt_decrypt(sender_role: ConnectionRole, v1: bool, crypto_backend: type[BaseCryptoBackend]) -> None:
    key = urandom(256)

    initial_message, encrypted = _make_encrypted(sender_role, v1, crypto_backend, key)
    decrypted = encrypted.decrypt(key, sender_role, v1)

    assert initial_message.salt == decrypted.salt
    assert initial_message.session_id == decrypted.session_id
    assert initial_message.message_id == decrypted.message_id
    assert initial_message.seq_no == decrypted.seq_no
    assert initial_message.data == decrypted.data


@enc_parametrize
def test_decrypt_wrong_auth_key(sender_role: ConnectionRole, v1: bool, crypto_backend: type[BaseCryptoBackend]) -> None:
    key = urandom(256)
    _, encrypted = _make_encrypted(sender_role, v1, crypto_backend, key)

    with pt.raises(ValueError, match="Invalid auth_key"):
        encrypted.decrypt(urandom(256), sender_role, v1)


@enc_parametrize
def test_decrypt_tampered_ciphertext(
        sender_role: ConnectionRole, v1: bool, crypto_backend: type[BaseCryptoBackend],
) -> None:
    key = urandom(256)
    _, encrypted = _make_encrypted(sender_role, v1, crypto_backend, key)

    tampered_data = bytearray(encrypted.encrypted_data)
    tampered_data[0] ^= 0x01
    tampered = EncryptedMessagePacket(
        encrypted.auth_key_id, encrypted.message_key, bytes(tampered_data), crypto_backend=crypto_backend,
    )

    with pt.raises(ValueError, match="Invalid message key"):
        tampered.decrypt(key, sender_role, v1)


@enc_parametrize
def test_decrypt_wrong_message_key(
        sender_role: ConnectionRole, v1: bool, crypto_backend: type[BaseCryptoBackend],
) -> None:
    key = urandom(256)
    _, encrypted = _make_encrypted(sender_role, v1, crypto_backend, key)

    wrong_key = EncryptedMessagePacket(
        encrypted.auth_key_id, urandom(16), encrypted.encrypted_data, crypto_backend=crypto_backend,
    )

    with pt.raises(ValueError, match="Invalid message key"):
        wrong_key.decrypt(key, sender_role, v1)

