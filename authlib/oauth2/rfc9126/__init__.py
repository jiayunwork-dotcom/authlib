"""authlib.oauth2.rfc9126.
~~~~~~~~~~~~~~~~~~~~~~~~

Pushed Authorization Requests (PAR).
"""

from .authorization_server import PushedAuthorizationRequests
from .endpoint import PushedAuthorizationRequestEndpoint
from .errors import InvalidRequestUriError
from .registry import REQUEST_URI_PREFIX
from .registry import PushedRequest
from .registry import PushedRequestRegistry

__all__ = [
    "PushedAuthorizationRequests",
    "PushedAuthorizationRequestEndpoint",
    "PushedRequest",
    "PushedRequestRegistry",
    "InvalidRequestUriError",
    "REQUEST_URI_PREFIX",
]
