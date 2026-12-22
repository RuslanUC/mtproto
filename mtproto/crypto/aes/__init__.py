from .base_backend import BaseCryptoBackend
from .stub_backend import StubCryptoBackend

DEFAULT_BACKEND = StubCryptoBackend

try:
    from .tgcrypto_backend import TgcryptoCryptoBackend
except ImportError:
    TgcryptoCryptoBackend = None
else:
    DEFAULT_BACKEND = TgcryptoCryptoBackend

try:
    from .pyaes_backend import PyaesCryptoBackend
except ImportError:
    PyaesCryptoBackend = None
else:
    if DEFAULT_BACKEND is StubCryptoBackend:
        DEFAULT_BACKEND = PyaesCryptoBackend


if DEFAULT_BACKEND is StubCryptoBackend:  # pragma: no cover
    raise ImportWarning(
        "Expected at least one or (tgcrypto, pyaes) to be installed. "
        "You wont be able to use obfuscated transports or mtproto messages encryption/decryption."
    )

CtrTuple = tuple[bytes, bytes, bytearray]
