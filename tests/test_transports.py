from os import urandom
from random import randint
from zlib import crc32

import pytest
import wsproto
from wsproto.events import Request, AcceptConnection, CloseConnection

from mtproto.crypto import BaseCryptoBackend
from mtproto.crypto.aes import PyaesCryptoBackend, TgcryptoCryptoBackend
from mtproto.enums import ConnectionRole, TransportEvent
from mtproto.transport import Connection, transports, RxBuffer, TxBuffer
from mtproto.transport.packets import UnencryptedMessagePacket, QuickAckPacket, ErrorPacket, EncryptedMessagePacket, \
    BasePacket, DecryptedMessagePacket
import pytest as pt

from mtproto.transport.transports.base_transport import BaseTransport


default_parameters_no_full = [
    (transports.AbridgedTransport, False,),
    (transports.AbridgedTransport, True,),
    (transports.IntermediateTransport, False,),
    (transports.IntermediateTransport, True,),
    (transports.PaddedIntermediateTransport, False,),
    (transports.PaddedIntermediateTransport, True,),
]
default_parameters_no_http = [
    *default_parameters_no_full,
    (transports.FullTransport, False,),
]
parametrize_no_http = pt.mark.parametrize("transport_cls,transport_obf", default_parameters_no_http)
default_parametrize = pt.mark.parametrize("transport_cls,transport_obf", [
    *default_parameters_no_http,
    (transports.HttpTransport, False,),
    # (transports.WsTransport, False,),
])


def test_no_transport():
    srv = Connection(ConnectionRole.SERVER)
    cli = Connection(ConnectionRole.CLIENT)

    srv.data_received(b"")
    assert srv.next_event() is None
    with pt.raises(ValueError):
        cli.next_event()


@default_parametrize
def test_small_unencrypted(transport_cls: type[BaseTransport], transport_obf: bool):
    srv = Connection(ConnectionRole.SERVER)
    cli = Connection(ConnectionRole.CLIENT, transport=transport_cls, obfuscated=transport_obf)

    message_id = int.from_bytes(urandom(2), "little")
    small_payload = urandom(16)
    to_send = cli.send(UnencryptedMessagePacket(message_id, small_payload))
    srv.data_received(to_send)
    received = srv.next_event()
    assert isinstance(received, UnencryptedMessagePacket)
    assert received.message_id == message_id
    assert received.message_data == small_payload


@pt.mark.parametrize("transport_cls,transport_obf,quick_ack", [
    *[(*params, True) for params in default_parameters_no_full],
    (transports.FullTransport, False, False,),
])
def test_quick_ack(
        transport_cls: type[BaseTransport], transport_obf: bool, quick_ack: bool,
):
    srv = Connection(ConnectionRole.SERVER)
    cli = Connection(ConnectionRole.CLIENT, transport=transport_cls, obfuscated=transport_obf)

    # Client MUST send something first
    srv.data_received(cli.send(UnencryptedMessagePacket(0, b"1234")))
    assert srv.next_event() is not None

    if quick_ack:
        token = b"".join([b"\x80", urandom(2), b"\x80"])
        to_send = srv.send(QuickAckPacket(token))
        cli.data_received(to_send)
        received = cli.next_event()
        assert isinstance(received, QuickAckPacket)
        assert received.token == token


@default_parametrize
def test_error(transport_cls: type[BaseTransport], transport_obf: bool):
    srv = Connection(ConnectionRole.SERVER)
    cli = Connection(ConnectionRole.CLIENT, transport=transport_cls, obfuscated=transport_obf)

    # Client MUST send something first
    srv.data_received(cli.send(UnencryptedMessagePacket(0, b"1234")))
    assert srv.next_event() is not None

    error_code = randint(400, 599)
    to_send = srv.send(ErrorPacket(error_code))
    cli.data_received(to_send)
    received = cli.next_event()
    assert isinstance(received, ErrorPacket)
    assert received.error_code == error_code


@default_parametrize
@pytest.mark.parametrize("crypto_backend", [PyaesCryptoBackend, TgcryptoCryptoBackend])
def test_encrypted(transport_cls: type[BaseTransport], transport_obf: bool, crypto_backend: type[BaseCryptoBackend]):
    srv = Connection(ConnectionRole.SERVER, crypto_backend=crypto_backend)
    cli = Connection(ConnectionRole.CLIENT, transport_cls, transport_obf, crypto_backend=crypto_backend)

    key_id = int.from_bytes(urandom(4), "little")
    msg_id = urandom(16)
    data = urandom(32)
    to_send = cli.send(EncryptedMessagePacket(key_id, msg_id, data))
    srv.data_received(to_send)
    received = srv.next_event()
    assert isinstance(received, EncryptedMessagePacket)
    assert received.auth_key_id == key_id
    assert received.message_key == msg_id
    assert received.encrypted_data == data


@default_parametrize
def test_receive_empty(transport_cls: type[BaseTransport], transport_obf: bool):
    srv = Connection(ConnectionRole.SERVER)
    cli = Connection(ConnectionRole.CLIENT, transport=transport_cls, obfuscated=transport_obf)

    # Client MUST send something first
    srv.data_received(cli.send(UnencryptedMessagePacket(0, b"1234")))
    assert srv.next_event() is not None

    assert cli.next_event() is None
    assert srv.next_event() is None


@default_parametrize
def test_big_unencrypted(transport_cls: type[BaseTransport], transport_obf: bool):
    srv = Connection(ConnectionRole.SERVER)
    cli = Connection(ConnectionRole.CLIENT, transport=transport_cls, obfuscated=transport_obf)

    message_id = int.from_bytes(urandom(2), "little")
    big_payload = urandom(16 * 1024)
    to_send = cli.send(UnencryptedMessagePacket(message_id, big_payload))
    srv.data_received(to_send)
    received = srv.next_event()
    assert isinstance(received, UnencryptedMessagePacket)
    assert received.message_id == message_id
    assert received.message_data == big_payload


@default_parametrize
def test_separate_length(transport_cls: type[BaseTransport], transport_obf: bool):
    srv = Connection(ConnectionRole.SERVER)
    cli = Connection(ConnectionRole.CLIENT, transport=transport_cls, obfuscated=transport_obf)

    message_id = int.from_bytes(urandom(2), "little")
    small_payload = urandom(16)
    to_send = cli.send(UnencryptedMessagePacket(message_id, small_payload))
    srv.data_received(to_send[:1])
    assert srv.next_event() is None
    srv.data_received(to_send[1:4])
    assert srv.next_event() is None
    srv.data_received(to_send[4:])
    received = srv.next_event()
    assert isinstance(received, UnencryptedMessagePacket)
    assert received.message_id == message_id
    assert received.message_data == small_payload


@default_parametrize
@pytest.mark.parametrize("crypto_backend", [PyaesCryptoBackend, TgcryptoCryptoBackend])
def test_encrypt_decrypt(transport_cls: type[BaseTransport], transport_obf: bool, crypto_backend: type[BaseCryptoBackend]):
    auth_key = urandom(256)

    srv = Connection(ConnectionRole.SERVER, crypto_backend=crypto_backend)
    cli = Connection(ConnectionRole.CLIENT, transport_cls, transport_obf, crypto_backend=crypto_backend)

    to_send_decrypted = DecryptedMessagePacket(
        urandom(8),
        int.from_bytes(urandom(8), "little") >> 1,
        int.from_bytes(urandom(4), "little") >> 1,
        int.from_bytes(urandom(4), "little") >> 1,
        urandom(1024),
        crypto_backend=crypto_backend,
    )

    to_send = cli.send(to_send_decrypted.encrypt(auth_key, ConnectionRole.CLIENT))
    srv.data_received(to_send)
    received = srv.next_event()
    assert isinstance(received, EncryptedMessagePacket)
    received = received.decrypt(auth_key, ConnectionRole.CLIENT)
    assert isinstance(received, DecryptedMessagePacket)
    assert received.salt == to_send_decrypted.salt
    assert received.session_id == to_send_decrypted.session_id
    assert received.message_id == to_send_decrypted.message_id
    assert received.seq_no == to_send_decrypted.seq_no
    assert received.data == to_send_decrypted.data

    to_send = srv.send(to_send_decrypted.encrypt(auth_key, ConnectionRole.SERVER))
    cli.data_received(to_send)
    received = cli.next_event()
    assert isinstance(received, EncryptedMessagePacket)
    received = received.decrypt(auth_key, ConnectionRole.SERVER)
    assert isinstance(received, DecryptedMessagePacket)
    assert received.salt == to_send_decrypted.salt
    assert received.session_id == to_send_decrypted.session_id
    assert received.message_id == to_send_decrypted.message_id
    assert received.seq_no == to_send_decrypted.seq_no
    assert received.data == to_send_decrypted.data


@parametrize_no_http
def test_has_packet(transport_cls: type[BaseTransport], transport_obf: bool):
    srv = Connection(ConnectionRole.SERVER)
    cli = Connection(ConnectionRole.CLIENT, transport=transport_cls, obfuscated=transport_obf)

    assert not srv.has_packet()
    assert not cli.has_packet()

    to_send = b""
    packets = []
    for i in range(16):
        packets.append(packet := UnencryptedMessagePacket(i, urandom(16)))
        to_send += cli.send(packet)

    srv.data_received(to_send)
    received = srv.next_event()
    assert isinstance(received, UnencryptedMessagePacket)
    assert received.message_id == 0
    assert received.message_data == packets[0].message_data

    for i in range(1, 16):
        assert srv.has_packet()
        received = srv.next_event()
        assert isinstance(received, UnencryptedMessagePacket)
        assert received.message_id == i
        assert received.message_data == packets[i].message_data

    assert not srv.has_packet()


def test_full_obf_raises() -> None:
    with pt.raises(ValueError):
        cli = Connection(ConnectionRole.CLIENT, transport=transports.FullTransport, obfuscated=True)
        cli.send(ErrorPacket(400))


def test_full_quick_ack_raises() -> None:
    with pt.raises(TypeError):
        cli = Connection(ConnectionRole.CLIENT, transport=transports.FullTransport, obfuscated=False)
        cli.send(QuickAckPacket(b"\x80" * 4))


def test_invalid_transport() -> None:
    class NotSupportedTransport(BaseTransport):
        SUPPORTS_OBFUSCATION = True

        def write(self, packet: BasePacket) -> None:
            return None

        def _read(self) -> BasePacket | TransportEvent | None:
            return None

        def _has_packet(self) -> bool:
            return False

        def ready_read(self) -> bool:
            return False

        def ready_write(self) -> bool:
            return False

    with pt.raises(TypeError):
        cli = Connection(ConnectionRole.CLIENT, transport=NotSupportedTransport, obfuscated=True)
        cli.send(ErrorPacket(400))


def test_full_invalid_seq_no() -> None:
    srv = Connection(ConnectionRole.SERVER)
    cli = Connection(ConnectionRole.CLIENT, transport=transports.FullTransport, obfuscated=False)
    srv.data_received(cli.send(ErrorPacket(400)))
    assert isinstance(srv.next_event(), ErrorPacket)

    to_send = bytearray(cli.send(ErrorPacket(400)))
    to_send[4:8] = (int.from_bytes(to_send[4:8], "little") + 123).to_bytes(4, "little")
    to_send[-4:] = crc32(to_send[:-4]).to_bytes(4, byteorder="little")
    srv.data_received(bytes(to_send))
    assert srv.next_event() is TransportEvent.DISCONNECT


def test_full_invalid_crc() -> None:
    srv = Connection(ConnectionRole.SERVER)
    cli = Connection(ConnectionRole.CLIENT, transport=transports.FullTransport, obfuscated=False)
    to_send = cli.send(ErrorPacket(400))
    to_send = bytearray(to_send)
    to_send[-4:] = (int.from_bytes(to_send[-4:], "little") + 1).to_bytes(4, "little")
    srv.data_received(to_send)
    assert srv.next_event() is TransportEvent.DISCONNECT


@default_parametrize
def test_opposite(transport_cls: type[BaseTransport], transport_obf: bool):
    cli = Connection(ConnectionRole.CLIENT, transport=transport_cls, obfuscated=transport_obf)
    opp = cli.opposite()

    assert opp._role == ConnectionRole.SERVER
    assert opp._transport_cls == transport_cls
    assert opp._obfuscated == transport_obf


@parametrize_no_http
def test_peek_small_unencrypted(transport_cls: type[BaseTransport], transport_obf: bool):
    srv = Connection(ConnectionRole.SERVER)
    cli = Connection(ConnectionRole.CLIENT, transport=transport_cls, obfuscated=transport_obf)

    message_id_1 = int.from_bytes(urandom(2), "little")
    message_id_2 = int.from_bytes(urandom(2), "little")
    small_payload_1 = urandom(16)
    small_payload_2 = urandom(16)
    srv.data_received(
        cli.send(UnencryptedMessagePacket(message_id_1, small_payload_1))
        + cli.send(UnencryptedMessagePacket(message_id_2, small_payload_2))
    )
    received = srv.next_event()
    assert isinstance(received, UnencryptedMessagePacket)
    assert received.message_id == message_id_1
    assert received.message_data == small_payload_1

    assert srv.has_packet()

    peeked = srv.peek_packet()
    assert isinstance(peeked, UnencryptedMessagePacket)
    assert peeked.message_id == message_id_2
    assert peeked.message_data == small_payload_2

    assert srv.has_packet()

    received_2 = srv.next_event()
    assert isinstance(received_2, UnencryptedMessagePacket)
    assert received_2.message_id == message_id_2
    assert received_2.message_data == small_payload_2

    assert not srv.has_packet()


@parametrize_no_http
def test_byte_by_byte(transport_cls: type[BaseTransport], transport_obf: bool):
    srv = Connection(ConnectionRole.SERVER)
    cli = Connection(ConnectionRole.CLIENT, transport=transport_cls, obfuscated=transport_obf)

    assert not srv.has_packet()
    assert not cli.has_packet()

    packet = UnencryptedMessagePacket(1, urandom(16))
    to_send = cli.send(packet)

    for pos, byte in enumerate(to_send, start=1):
        srv.data_received(bytes([byte]))
        if pos == len(to_send):
            assert srv.has_packet()
        else:
            assert not srv.has_packet()

    received = srv.next_event()
    assert isinstance(received, UnencryptedMessagePacket)
    assert received == packet

    assert not srv.has_packet()


@parametrize_no_http
def test_packet_too_large(transport_cls: type[BaseTransport], transport_obf: bool):
    srv = Connection(ConnectionRole.SERVER)
    cli = Connection(ConnectionRole.CLIENT, transport=transport_cls, obfuscated=transport_obf)

    assert not srv.has_packet()
    assert not cli.has_packet()

    packet = UnencryptedMessagePacket(1, bytearray(1024 * 1024 * 2))
    srv.data_received(cli.send(packet))
    assert srv.next_event() is TransportEvent.DISCONNECT
    assert srv.peek_packet() is TransportEvent.DISCONNECT
    assert srv.next_event() is TransportEvent.DISCONNECT


def test_ws_server_handshake_not_framed():
    srv = Connection(ConnectionRole.SERVER, transport=transports.WsTransport)
    cli = Connection(ConnectionRole.CLIENT, transport=transports.WsTransport)

    handshake = cli.send(UnencryptedMessagePacket(0, urandom(16)))
    assert handshake.startswith(b"GET /apiws HTTP/1.1")

    srv.data_received(handshake)
    assert srv.next_event() is None

    response = srv.send(None)
    assert response.startswith(b"HTTP/1.1 101 Switching Protocols")


def test_ws_ready_read_before_read():
    srv = transports.WsTransport(ConnectionRole.SERVER, RxBuffer(), TxBuffer())
    assert srv.ready_read()

    cli = transports.WsTransport(ConnectionRole.CLIENT, RxBuffer(), TxBuffer())
    assert not cli.ready_read()


@pt.mark.parametrize("transport_obf", [False, True])
def test_intermediate_partial_packet(transport_obf: bool) -> None:
    srv = Connection(ConnectionRole.SERVER)
    cli = Connection(ConnectionRole.CLIENT, transport=transports.IntermediateTransport, obfuscated=transport_obf)

    to_send = cli.send(UnencryptedMessagePacket(0, urandom(16)))
    srv.data_received(to_send[:-1])
    assert srv.next_event() is None


def test_full_invalid_length() -> None:
    srv = Connection(ConnectionRole.SERVER)
    srv.data_received((8).to_bytes(4, "little") + b"\x00" * 4)
    assert srv.next_event() is TransportEvent.DISCONNECT


@pytest.mark.parametrize("crypto_srv", [PyaesCryptoBackend, TgcryptoCryptoBackend])
@pytest.mark.parametrize("crypto_cli", [PyaesCryptoBackend, TgcryptoCryptoBackend])
def test_obfuscated_interop_pyaes_tgcrypto(
        crypto_srv: type[BaseCryptoBackend], crypto_cli: type[BaseCryptoBackend],
) -> None:
    cli = Connection(ConnectionRole.CLIENT, transports.IntermediateTransport, True, crypto_backend=crypto_cli)
    srv = Connection(ConnectionRole.SERVER, crypto_backend=crypto_srv)

    message_id = int.from_bytes(urandom(2), "little")
    payload = urandom(16)
    srv.data_received(cli.send(UnencryptedMessagePacket(message_id, payload)))

    received = srv.next_event()
    assert isinstance(received, UnencryptedMessagePacket)
    assert received.message_id == message_id
    assert received.message_data == payload


def test_http_response_in_chunks():
    cli = Connection(ConnectionRole.CLIENT, transport=transports.HttpTransport)
    cli.send(UnencryptedMessagePacket(0, b"request"))

    packet = UnencryptedMessagePacket(int.from_bytes(urandom(2), "little"), urandom(64))
    body = packet.write()
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
    )
    split = response.index(b"\r\n\r\n") + 4 + 5

    cli.data_received(response[:split])
    assert cli.next_event() is None

    cli.data_received(response[split:])
    received = cli.next_event()
    assert isinstance(received, UnencryptedMessagePacket)
    assert received == packet


def test_http_error_response_recovery():
    cli = Connection(ConnectionRole.CLIENT, transport=transports.HttpTransport)
    cli.send(UnencryptedMessagePacket(0, b"request"))

    cli.data_received(b"HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\n\r\nerror")
    received = cli.next_event()
    assert isinstance(received, ErrorPacket)
    assert received.error_code == 404

    cli.send(UnencryptedMessagePacket(0, b"request"))

    packet = UnencryptedMessagePacket(int.from_bytes(urandom(2), "little"), urandom(16))
    body = packet.write()
    cli.data_received(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    received = cli.next_event()
    assert isinstance(received, UnencryptedMessagePacket)
    assert received == packet


def test_ws_connection_closed():
    srv = transports.WsTransport(ConnectionRole.SERVER, RxBuffer(), TxBuffer())
    client = wsproto.WSConnection(wsproto.ConnectionType.CLIENT)

    srv.rx_buffer.data_received(client.send(Request(host="127.0.0.1", target="/apiws", subprotocols=["binary"])))
    assert srv.read() is None

    client.receive_data(srv.tx_buffer.get_data())
    assert isinstance(next(iter(client.events())), AcceptConnection)

    srv.rx_buffer.data_received(client.send(CloseConnection(code=1000)))
    assert srv.read() is TransportEvent.DISCONNECT


@pt.mark.parametrize(
    "header,expected",
    [
        (b"POST", transports.HttpTransport),
        (b"GET ", transports.WsTransport),
    ]
)
def test_from_buffer_only_tcp(header: bytes, expected: type[BaseTransport]) -> None:
    assert BaseTransport.from_buffer(RxBuffer(header), TxBuffer(), _only_tcp=True) is None
    transport = BaseTransport.from_buffer(RxBuffer(header), TxBuffer())
    assert isinstance(transport, expected)


def test_from_buffer_only_tcp_allows_tcp() -> None:
    transport = BaseTransport.from_buffer(RxBuffer(b"\xef"), TxBuffer(), _only_tcp=True)
    assert isinstance(transport, transports.AbridgedTransport)
