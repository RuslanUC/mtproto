from __future__ import annotations

from abc import ABC
from hashlib import sha256, sha1
from io import BytesIO
from os import urandom

from mtproto.crypto import kdf, kdf_v1, BaseCryptoBackend, DEFAULT_BACKEND
from mtproto.enums import ConnectionRole
from mtproto.utils import AutoRepr, Long, Int
from .base_packet import BasePacket
from .quick_ack_packet import QuickAckPacket


class MessagePacket(BasePacket, ABC):
    @classmethod
    def parse(
            cls, payload: bytes, needs_quick_ack: bool = False, *,
            crypto_backend: type[BaseCryptoBackend] = DEFAULT_BACKEND,
    ) -> MessagePacket | None:
        buf = BytesIO(payload)
        auth_key_id = Long.read(buf)
        if auth_key_id == 0:
            message_id = Long.read(buf)
            message_length = Int.read(buf)
            return UnencryptedMessagePacket(message_id, buf.read(message_length))

        message_key = buf.read(16)
        encrypted_data = buf.read()
        return EncryptedMessagePacket(
            auth_key_id, message_key, encrypted_data, needs_quick_ack, crypto_backend=crypto_backend,
        )


class UnencryptedMessagePacket(MessagePacket, AutoRepr):
    __slots__ = ("message_id", "message_data",)

    def __init__(self, message_id: int, message_data: bytes):
        self.message_id = message_id
        self.message_data = message_data

    def write(self) -> bytes:
        return (
                Long.write(0) +
                Long.write(self.message_id) +
                Int.write(len(self.message_data)) +
                self.message_data
        )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, self.__class__):
            return False
        return self.message_id == other.message_id and self.message_data == other.message_data


class EncryptedMessagePacket(MessagePacket, AutoRepr):
    __slots__ = ("auth_key_id", "message_key", "encrypted_data", "needs_quick_ack", "_crypto_backend",)

    def __init__(
            self, auth_key_id: int, message_key: bytes, encrypted_data: bytes, needs_quick_ack: bool = False, *,
            crypto_backend: type[BaseCryptoBackend] = DEFAULT_BACKEND,
    ):
        self.auth_key_id = auth_key_id
        self.message_key = message_key
        self.encrypted_data = encrypted_data
        self.needs_quick_ack = needs_quick_ack
        self._crypto_backend = crypto_backend

    def write(self) -> bytes:
        return (
                Long.write(self.auth_key_id) +
                self.message_key +
                self.encrypted_data
        )

    def decrypt(self, auth_key: bytes, sender_role: ConnectionRole, v1: bool = False) -> DecryptedMessagePacket:
        if (got_key_id := Long.read_bytes(sha1(auth_key).digest()[-8:])) != self.auth_key_id:
            raise ValueError(f"Invalid auth_key: expected key with id {got_key_id}, got {self.auth_key_id}")

        kdf_func = kdf_v1 if v1 else kdf
        aes_key, aes_iv = kdf_func(auth_key, self.message_key, sender_role is ConnectionRole.CLIENT)

        decrypted = self._crypto_backend.ige256_decrypt(self.encrypted_data, aes_key, aes_iv)

        if v1:
            data_length = 32 + Int.read_bytes(decrypted[28:32], signed=False)
            expected_message_key = sha1(decrypted[:data_length]).digest()[4:20]
        else:
            key_offset = 88 + (0 if sender_role is ConnectionRole.CLIENT else 8)
            expected_message_key = sha256(auth_key[key_offset:key_offset + 32] + decrypted).digest()[8:24]

        if expected_message_key != self.message_key:
            raise ValueError("Invalid message key")

        return DecryptedMessagePacket.parse(decrypted, crypto_backend=self._crypto_backend)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, self.__class__):
            return False
        return (
                self.auth_key_id == other.auth_key_id
                and self.message_key == other.message_key
                and self.encrypted_data == other.encrypted_data
                and self.needs_quick_ack == other.needs_quick_ack
        )


class DecryptedMessagePacket(MessagePacket, AutoRepr):
    __slots__ = ("salt", "session_id", "message_id", "seq_no", "data", "padding", "_crypto_backend",)

    def __init__(
            self, salt: bytes, session_id: int, message_id: int, seq_no: int, data: bytes, padding: bytes | None = None,
            *, crypto_backend: type[BaseCryptoBackend] = DEFAULT_BACKEND,
    ):
        self.salt = salt
        self.session_id = session_id
        self.message_id = message_id
        self.seq_no = seq_no
        self.data = data
        self.padding = padding or b""
        self._crypto_backend = crypto_backend

    def write(self) -> bytes:
        raise NotImplementedError(
            f"{self.__class__.__name__}.write is not implemented. "
            f"You should call {self.__class__.__name__}.encrypt and call .write on returned encrypted message."
        )

    @classmethod
    def parse(
            cls, payload: bytes, *args, crypto_backend: type[BaseCryptoBackend] = DEFAULT_BACKEND, **kwargs,
    ) -> DecryptedMessagePacket:
        buf = BytesIO(payload)
        salt = buf.read(8)
        session_id = Long.read(buf)
        message_id = Long.read(buf)
        seq_no = Int.read(buf)
        length = Int.read(buf)

        return cls(
            salt,
            session_id,
            message_id,
            seq_no,
            buf.read(length),
            buf.read(),
            crypto_backend=crypto_backend,
        )

    def encrypt(self, auth_key: bytes, sender_role: ConnectionRole, v1: bool = False) -> EncryptedMessagePacket:
        data = (
                self.salt
                + Long.write(self.session_id)
                + Long.write(self.message_id)
                + Int.write(self.seq_no)
                + Int.write(len(self.data))
                + self.data
        )

        padding = urandom(-(len(data) + 12) % 16 + 12)

        if v1:
            msg_key = sha1(data).digest()[4:20]
            aes_key, aes_iv = kdf_v1(auth_key, msg_key, sender_role == ConnectionRole.CLIENT)
        else:
            key_offset = 88 + (0 if sender_role == ConnectionRole.CLIENT else 8)
            msg_key_large = sha256(auth_key[key_offset:key_offset + 32] + data + padding).digest()
            msg_key = msg_key_large[8:24]
            aes_key, aes_iv = kdf(auth_key, msg_key, sender_role == ConnectionRole.CLIENT)

        return EncryptedMessagePacket(
            Long.read_bytes(sha1(auth_key).digest()[-8:]),
            msg_key,
            self._crypto_backend.ige256_encrypt(data + padding, aes_key, aes_iv),
        )

    def quick_ack_response(self, auth_key: bytes, sender_role: ConnectionRole) -> QuickAckPacket:
        key_offset = 88 + (0 if sender_role == ConnectionRole.CLIENT else 8)
        msg_key_large = sha256(
            auth_key[key_offset:key_offset + 32]
            + self.salt
            + Long.write(self.session_id)
            + Long.write(self.message_id)
            + Int.write(self.seq_no)
            + Int.write(len(self.data))
            + self.data
            + self.padding
        ).digest()

        quick_ack_token = Int.read_bytes(msg_key_large[:4], signed=False)
        return QuickAckPacket(Int.write(quick_ack_token | 0x80000000, signed=False))

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, self.__class__):
            return False

        return (
                self.salt == other.salt
                and self.session_id == other.session_id
                and self.message_id == other.message_id
                and self.seq_no == other.seq_no
                and self.data == other.data
                and self.padding == other.padding
        )
