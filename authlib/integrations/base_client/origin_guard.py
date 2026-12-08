"""Credential origin allowlists for the OAuth 2.0 HTTP clients.

The ``credential_origins`` configuration separates the destinations that may
receive the bearer access token (``resource``) from the destinations that may
receive token-endpoint credentials (``token``).

Origins are canonicalised as ``https://<ascii-host>:<port>`` where an omitted
port means ``443`` and host comparison is case-insensitive.  Every request
that carries library-managed credentials is checked against the chain that
started it, so redirect hops and manually re-sent ``next`` requests can never
borrow a decision made for another chain.
"""

from __future__ import annotations

import re
from contextlib import contextmanager
from contextvars import ContextVar
from urllib.parse import urlsplit

from .errors import OAuthError

#: Error code used when a credential-bearing request targets an origin that
#: is not trusted by the active ``credential_origins`` configuration.
UNTRUSTED_ORIGIN = "untrusted_origin"

RESOURCE = "resource"
TOKEN = "token"

#: Attribute used to bind a chain to a concrete request object (requests
#: ``PreparedRequest`` or httpx ``Request``).
CHAIN_ATTR = "_authlib_credential_chain"

_CHAIN_STACK: ContextVar[tuple[OriginChain, ...]] = ContextVar(
    "authlib_credential_chain_stack",
    default=(),
)

# A single origin as accepted in the configuration: https://host[:port],
# with an ASCII domain / IP literal.  Userinfo, paths, queries and fragments
# are rejected by this shape check; :func:`normalize_origin` performs the
# authoritative validation and canonicalisation.
_ORIGIN_SHAPE_RE = re.compile(
    r"^https://"
    r"(?:"
    r"\[[0-9a-fA-F:]+\]"  # IPv6 literal, brackets included
    r"|(?:\d{1,3}\.){3}\d{1,3}"  # IPv4 literal
    r"|[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
    r")"
    r"(?::\d{1,5})?$"
)


def _untrusted(message: str) -> OAuthError:
    return OAuthError(error=UNTRUSTED_ORIGIN, description=message)


def _canonical_origin(scheme: str, host: str, port: int, ipv6: bool) -> str:
    if ipv6 or ":" in host:
        host = f"[{host}]"
    return f"{scheme.lower()}://{host.lower()}:{port}"


def normalize_origin(value: object) -> str:
    """Validate a configured origin and return its canonical form.

    :raises ValueError: when ``value`` is not a valid ``https://host[:port]``
        origin using an ASCII host.
    """
    if not isinstance(value, str) or not value:
        raise ValueError(
            "credential_origins entries must be non-empty strings of the "
            "form 'https://host[:port]'"
        )
    if any(character.isspace() for character in value):
        raise ValueError(
            f"Invalid credential origin {value!r}: whitespace is not allowed"
        )

    try:
        parts = urlsplit(value)
    except ValueError as exc:  # pragma: no cover - urlsplit is permissive
        raise ValueError(f"Invalid credential origin {value!r}: {exc}") from exc

    if parts.scheme.lower() != "https":
        raise ValueError(
            f"Invalid credential origin {value!r}: only HTTPS origins are allowed"
        )
    # ``username`` is ``None`` when there is no userinfo and ``''`` for an
    # empty ``user@`` authority, so an explicit ``is not None`` check covers
    # both cases.
    if parts.username is not None or parts.password is not None:
        raise ValueError(
            f"Invalid credential origin {value!r}: user information is not allowed"
        )
    if parts.query or parts.fragment:
        raise ValueError(
            f"Invalid credential origin {value!r}: origin must not contain a "
            "query string or fragment"
        )
    if parts.path not in ("", "/"):
        raise ValueError(
            f"Invalid credential origin {value!r}: origin must not contain a path"
        )

    host = parts.hostname
    if not host or not host.isascii():
        raise ValueError(
            f"Invalid credential origin {value!r}: host must be an ASCII domain name"
        )

    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"Invalid credential origin {value!r}: bad port") from exc
    if port is None:
        port = 443
    if not 1 <= port <= 65535:
        raise ValueError(f"Invalid credential origin {value!r}: port out of range")

    if not _ORIGIN_SHAPE_RE.match(value.rstrip("/")):
        raise ValueError(f"Invalid credential origin {value!r}")

    return _canonical_origin("https", host, port, ipv6="[" in value)


def origin_key(url: object) -> str:
    """Return the canonical origin of a request URL.

    Unlike :func:`normalize_origin` this accepts full URLs (with paths,
    queries and fragments) and raises :class:`OAuthError` with
    ``untrusted_origin`` for addresses that must never carry credentials.
    """
    text = url if isinstance(url, str) else str(url)
    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise _untrusted(f"Cannot parse request URL {text!r}: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme != "https":
        raise _untrusted(
            f"Refusing to send credentials to a non-HTTPS origin: {text!r}"
        )
    if parts.username is not None or parts.password is not None:
        raise _untrusted(
            f"Refusing to send credentials to a URL containing user information: {text!r}"
        )

    host = parts.hostname
    if not host or not host.isascii():
        raise _untrusted(
            f"Refusing to send credentials to a URL with a non-ASCII or missing host: {text!r}"
        )

    try:
        port = parts.port
    except ValueError as exc:
        raise _untrusted(
            f"Refusing to send credentials to a URL with a bad port: {text!r}"
        ) from exc
    if port is None:
        port = 443
    if not 1 <= port <= 65535:
        raise _untrusted(
            f"Refusing to send credentials to a URL with a bad port: {text!r}"
        )

    return _canonical_origin("https", host, port, ipv6="[" in parts.netloc)


def validate_credential_origins(config: object) -> dict[str, list[str]] | None:
    """Validate the ``credential_origins`` argument and return a deep copy.

    ``None`` disables the feature.  Otherwise the value must be a dict with
    exactly the ``resource`` and ``token`` keys, each mapped to a list of
    origin strings.  Mutating the caller's dict or lists after construction
    therefore cannot affect the client.
    """
    if config is None:
        return None

    if not isinstance(config, dict):
        raise ValueError(
            "credential_origins must be a dict with exactly the 'resource' and "
            "'token' keys"
        )

    keys = set(config)
    if keys != {RESOURCE, TOKEN}:
        raise ValueError(
            "credential_origins must contain exactly the 'resource' and 'token' "
            f"keys, got: {sorted(keys)}"
        )

    copied: dict[str, list[str]] = {}
    for kind in (RESOURCE, TOKEN):
        origins = config[kind]
        if not isinstance(origins, list):
            raise ValueError(
                f"credential_origins[{kind!r}] must be a list of HTTPS origin strings"
            )
        # Validate every entry up front so construction fails on bad config.
        for origin in origins:
            normalize_origin(origin)
        copied[kind] = list(origins)

    return copied


class OriginChain:
    """A single credential-delivery chain (one top-level call and its hops).

    Resource chains only require every hop origin to belong to the resource
    allowlist.  Token chains pin themselves to the origin of the first
    actually-sent request; every later hop must stay on that origin even when
    other origins are present in the token allowlist.
    """

    __slots__ = ("kind", "origins", "pinned_origin")

    def __init__(self, kind: str, origins: frozenset[str]):
        self.kind = kind
        self.origins = origins
        self.pinned_origin: str | None = None

    def check(self, url: object) -> str:
        origin = origin_key(url)
        if self.kind == TOKEN:
            if self.pinned_origin is None:
                if origin not in self.origins:
                    raise _untrusted(
                        f"Token request origin {origin!r} is not allowed by "
                        "credential_origins['token']"
                    )
                self.pinned_origin = origin
            elif origin != self.pinned_origin:
                raise _untrusted(
                    f"Token redirect chain must stay on the first origin "
                    f"{self.pinned_origin!r}; refused hop to {origin!r}"
                )
        elif origin not in self.origins:
            raise _untrusted(
                f"Resource request origin {origin!r} is not allowed by "
                "credential_origins['resource']"
            )
        return origin


@contextmanager
def chain_context(chain: OriginChain):
    """Make ``chain`` the active chain for the current execution context."""
    token = _CHAIN_STACK.set(_CHAIN_STACK.get() + (chain,))
    try:
        yield chain
    finally:
        _CHAIN_STACK.reset(token)


def current_chain() -> OriginChain | None:
    stack = _CHAIN_STACK.get()
    return stack[-1] if stack else None


def chain_for_request(request: object) -> OriginChain | None:
    """Resolve the chain that produced (or is driving) ``request``.

    A chain stamped directly on the request (e.g. a response's ``next`` /
    ``next_request`` that is later sent back through the client) always wins
    over the context chain, so interleaved chains never share a decision.
    """
    chain = getattr(request, CHAIN_ATTR, None)
    if chain is not None:
        return chain
    return current_chain()


def stamp_chain(request: object, chain: OriginChain) -> None:
    try:
        setattr(request, CHAIN_ATTR, chain)
    except (AttributeError, TypeError):  # pragma: no cover - defensive
        pass


class OriginGuard:
    """Holds the validated allowlists and enforces them at the wire layer."""

    def __init__(self, config: object):
        self.raw = validate_credential_origins(config)
        if self.raw is None:
            self.enabled = False
            self.resource_origins: frozenset[str] = frozenset()
            self.token_origins: frozenset[str] = frozenset()
        else:
            self.enabled = True
            self.resource_origins = frozenset(
                normalize_origin(origin) for origin in self.raw[RESOURCE]
            )
            self.token_origins = frozenset(
                normalize_origin(origin) for origin in self.raw[TOKEN]
            )

    def make_chain(self, kind: str) -> OriginChain:
        origins = self.resource_origins if kind == RESOURCE else self.token_origins
        return OriginChain(kind, origins)

    def resolve_chain(self, request: object) -> OriginChain | None:
        if not self.enabled:
            return None
        return chain_for_request(request)

    def enforce(self, request: object) -> None:
        """Check the URL of a request about to be handed to the transport."""
        if not self.enabled:
            return
        chain = chain_for_request(request)
        if chain is None:
            # Requests outside a managed credential chain (e.g. explicit
            # ``withhold_token=True`` or a caller-supplied auth) keep the
            # historical behaviour.
            return
        chain.check(getattr(request, "url", request))
        stamp_chain(request, chain)

    def stamp_next(self, response: object, chain: OriginChain) -> None:
        """Bind a response's pending redirect request to ``chain``."""
        next_request = getattr(response, "next", None)
        if next_request is None:
            next_request = getattr(response, "next_request", None)
        if next_request is not None and getattr(next_request, CHAIN_ATTR, None) is None:
            stamp_chain(next_request, chain)
