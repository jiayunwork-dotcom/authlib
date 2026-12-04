"""In-process storage for Pushed Authorization Requests.

The reference store is intentionally process-local: PAR references are opaque
and single use, and the locking required to make a decision exclusive cannot
be shared safely without an application defined distributed store.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from dataclasses import field

from authlib.common.security import generate_token

from .errors import InvalidRequestUriError

#: Prefix of every ``request_uri`` issued by the PAR endpoint.
REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:"


@dataclass
class PushedRequest:
    """A single pushed authorization request stored under its reference."""

    #: The full ``request_uri`` reference handed back to the client.
    request_uri: str
    #: The authenticated client that pushed the request.
    client_id: str
    #: Frozen authorization request parameters.
    data: dict
    #: Every parameter name with all of its received values.
    datalist: dict
    #: The scope resolved during push-time validation.
    scope: str | None
    #: Seconds from the clock at which the reference was issued.
    issued_at: int
    #: Lifetime of the reference in seconds.
    ttl: int
    #: ``True`` once a granted or denied decision has consumed the reference.
    consumed: bool = False
    #: ``True`` while a decision is processing the reference exclusively.
    processing: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def is_expired(self, now: int) -> bool:
        return now >= self.issued_at + self.ttl


class PushedRequestRegistry:
    """Process-local registry mapping ``request_uri`` references to the
    validated authorization requests.

    The registry implements the reference lifecycle required by :rfc:`9126`:

    * :meth:`create` issues an opaque reference for a pushed request;
    * :meth:`resolve` returns the stored request for the consent view without
      consuming or locking it;
    * :meth:`claim` exclusively starts an authorization decision;
    * :meth:`consume` marks the decision as finished;
    * :meth:`release` rolls back an unfinished decision so that, while the
      reference is still valid, the end user may decide again.

    Unknown, expired, consumed, mismatched and already processing references
    all raise :class:`InvalidRequestUriError`.
    """

    #: Number of random characters appended to :data:`REQUEST_URI_PREFIX`.
    REQUEST_URI_LENGTH = 42

    def __init__(self, ttl: int, clock: Callable[[], int]):
        self.ttl = ttl
        self.clock = clock
        self._requests: dict[str, PushedRequest] = {}
        self._registry_lock = threading.Lock()

    def create(self, client_id, data, datalist, scope):
        request_uri = REQUEST_URI_PREFIX + generate_token(self.REQUEST_URI_LENGTH)
        pushed_request = PushedRequest(
            request_uri=request_uri,
            client_id=client_id,
            data=dict(data),
            datalist={key: list(values) for key, values in datalist.items()},
            scope=scope,
            issued_at=int(self.clock()),
            ttl=self.ttl,
        )
        with self._registry_lock:
            self._requests[request_uri] = pushed_request
            self._purge_expired()
        return pushed_request

    def resolve(self, request_uri, client_id):
        """Return the pushed request for the consent view.

        The view does not consume the reference and does not prevent another
        view from rendering it.
        """
        with self._registry_lock:
            self._purge_expired()
            pushed_request = self._requests.get(request_uri)
        if pushed_request is None:
            raise InvalidRequestUriError()
        with pushed_request.lock:
            self._ensure_usable(pushed_request)
            if pushed_request.client_id != client_id:
                raise InvalidRequestUriError()
        return pushed_request

    def claim(self, request_uri, client_id):
        """Start an exclusive authorization decision on the reference."""
        with self._registry_lock:
            self._purge_expired()
            pushed_request = self._requests.get(request_uri)
        if pushed_request is None:
            raise InvalidRequestUriError()
        with pushed_request.lock:
            self._ensure_usable(pushed_request)
            if pushed_request.client_id != client_id:
                raise InvalidRequestUriError()
            pushed_request.processing = True
        return pushed_request

    def consume(self, pushed_request):
        """Consume the reference once the decision is granted or denied."""
        with pushed_request.lock:
            pushed_request.processing = False
            pushed_request.consumed = True
        with self._registry_lock:
            self._requests.pop(pushed_request.request_uri, None)

    def release(self, pushed_request):
        """Release an unfinished decision so it can be decided again."""
        with pushed_request.lock:
            pushed_request.processing = False

    def _ensure_usable(self, pushed_request):
        if pushed_request.consumed or pushed_request.is_expired(int(self.clock())):
            raise InvalidRequestUriError()
        if pushed_request.processing:
            raise InvalidRequestUriError()

    def _purge_expired(self):
        now = int(self.clock())
        for request_uri in [
            uri
            for uri, pushed_request in self._requests.items()
            if pushed_request.is_expired(now)
        ]:
            self._requests.pop(request_uri, None)
