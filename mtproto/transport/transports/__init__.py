from .abridged import AbridgedTransport
from .full import FullTransport
from .intermediate import IntermediateTransport
from .padded_intermediate import PaddedIntermediateTransport

try:
    import h11
    from ._http_impl import HttpTransport
except ImportError:
    h11 = None
    from ._http_stub import HttpTransport
finally:
    del h11

try:
    import h11
    import wsproto
    from ._ws_impl import WsTransport
except ImportError:
    h11 = None
    wsproto = None
    from ._ws_stub import WsTransport
finally:
    del h11, wsproto
