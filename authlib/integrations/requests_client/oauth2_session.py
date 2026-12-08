from requests import Session
from requests.auth import AuthBase

from authlib.oauth2.auth import ClientAuth
from authlib.oauth2.auth import TokenAuth
from authlib.oauth2.client import OAuth2Client

from ..base_client import InvalidTokenError
from ..base_client import MissingTokenError
from ..base_client import OAuthError
from ..base_client import UnsupportedTokenTypeError
from ..base_client.origin_guard import CHAIN_ATTR
from ..base_client.origin_guard import RESOURCE
from ..base_client.origin_guard import TOKEN
from ..base_client.origin_guard import OriginGuard
from ..base_client.origin_guard import chain_context
from ..base_client.origin_guard import stamp_chain
from .utils import update_session_configure

__all__ = ["OAuth2Session", "OAuth2Auth"]


class OAuth2Auth(AuthBase, TokenAuth):
    """Sign requests for OAuth 2.0, currently only bearer token is supported."""

    def ensure_active_token(self):
        if self.client and not self.client.ensure_active_token(self.token):
            raise InvalidTokenError()

    def __call__(self, req):
        self.ensure_active_token()
        try:
            req.url, req.headers, req.body = self.prepare(
                req.url, req.headers, req.body
            )
        except KeyError as error:
            description = f"Unsupported token_type: {str(error)}"
            raise UnsupportedTokenTypeError(description=description) from error
        return req


class OAuth2ClientAuth(AuthBase, ClientAuth):
    """Attaches OAuth Client Authentication to the given Request object."""

    def __call__(self, req):
        req.url, req.headers, req.body = self.prepare(
            req.method, req.url, req.headers, req.body
        )
        return req


class OAuth2Session(OAuth2Client, Session):
    """Construct a new OAuth 2 client requests session.

    :param client_id: Client ID, which you get from client registration.
    :param client_secret: Client Secret, which you get from registration.
    :param authorization_endpoint: URL of the authorization server's
        authorization endpoint.
    :param token_endpoint: URL of the authorization server's token endpoint.
    :param token_endpoint_auth_method: client authentication method for
        token endpoint.
    :param revocation_endpoint: URL of the authorization server's OAuth 2.0
        revocation endpoint.
    :param revocation_endpoint_auth_method: client authentication method for
        revocation endpoint.
    :param scope: Scope that you needed to access user resources.
    :param state: Shared secret to prevent CSRF attack.
    :param redirect_uri: Redirect URI you registered as callback.
    :param token: A dict of token attributes such as ``access_token``,
        ``token_type`` and ``expires_at``.
    :param token_placement: The place to put token in HTTP request. Available
        values: "header", "body", "uri".
    :param update_token: A function for you to update token. It accept a
        :class:`OAuth2Token` as parameter.
    :param leeway: Time window in seconds before the actual expiration of the
        authentication token, that the token is considered expired and will
        be refreshed.
    :param default_timeout: If settled, every requests will have a default timeout.
    :param credential_origins: Optional dict with exactly the ``resource``
        and ``token`` keys, each mapping to a list of allowed HTTPS origins
        written as ``https://host[:port]`` (ASCII host, case-insensitive,
        omitted port defaults to ``443``).  The ``resource`` list bounds the
        origins that may receive the bearer token (including every redirect
        hop); the ``token`` list bounds ``fetch_token``/``refresh_token``
        requests, whose redirects stay pinned to the first origin.  An empty
        list rejects every request of that kind.  ``None`` (the default)
        keeps the historical behaviour.  The dict and lists are copied, so
        later mutations do not affect the session.  Disabled for calls that
        pass ``withhold_token=True`` or an explicit ``auth``.
    """

    client_auth_class = OAuth2ClientAuth
    token_auth_class = OAuth2Auth
    oauth_error_class = OAuthError
    SESSION_REQUEST_PARAMS = (
        "allow_redirects",
        "timeout",
        "cookies",
        "files",
        "proxies",
        "hooks",
        "stream",
        "verify",
        "cert",
        "json",
    )

    def __init__(
        self,
        client_id=None,
        client_secret=None,
        token_endpoint_auth_method=None,
        revocation_endpoint_auth_method=None,
        scope=None,
        state=None,
        redirect_uri=None,
        token=None,
        token_placement="header",
        update_token=None,
        leeway=60,
        default_timeout=None,
        credential_origins=None,
        **kwargs,
    ):
        self._origin_guard = OriginGuard(credential_origins)
        #: Defensive copy of the validated ``credential_origins`` config,
        #: or ``None`` when the origin restriction feature is disabled.
        self.credential_origins = self._origin_guard.raw

        Session.__init__(self)
        self.default_timeout = default_timeout
        update_session_configure(self, kwargs)

        OAuth2Client.__init__(
            self,
            session=self,
            client_id=client_id,
            client_secret=client_secret,
            token_endpoint_auth_method=token_endpoint_auth_method,
            revocation_endpoint_auth_method=revocation_endpoint_auth_method,
            scope=scope,
            state=state,
            redirect_uri=redirect_uri,
            token=token,
            token_placement=token_placement,
            update_token=update_token,
            leeway=leeway,
            **kwargs,
        )

    def fetch_access_token(self, url=None, **kwargs):
        """Alias for fetch_token."""
        return self.fetch_token(url, **kwargs)

    def fetch_token(
        self,
        url=None,
        body="",
        method="POST",
        headers=None,
        auth=None,
        grant_type=None,
        state=None,
        **kwargs,
    ):
        """Fetch an access token, enforcing the ``token`` origin list."""
        guard = self._origin_guard
        if not guard.enabled:
            return super().fetch_token(
                url,
                body=body,
                method=method,
                headers=headers,
                auth=auth,
                grant_type=grant_type,
                state=state,
                **kwargs,
            )

        chain = guard.make_chain(TOKEN)
        with chain_context(chain):
            return super().fetch_token(
                url,
                body=body,
                method=method,
                headers=headers,
                auth=auth,
                grant_type=grant_type,
                state=state,
                **kwargs,
            )

    def refresh_token(
        self, url=None, refresh_token=None, body="", auth=None, headers=None, **kwargs
    ):
        """Refresh an access token, enforcing the ``token`` origin list."""
        guard = self._origin_guard
        if not guard.enabled:
            return super().refresh_token(
                url,
                refresh_token=refresh_token,
                body=body,
                auth=auth,
                headers=headers,
                **kwargs,
            )

        chain = guard.make_chain(TOKEN)
        with chain_context(chain):
            return super().refresh_token(
                url,
                refresh_token=refresh_token,
                body=body,
                auth=auth,
                headers=headers,
                **kwargs,
            )

    def send(self, request, **kwargs):
        """Send a prepared request, checking every hop against its chain."""
        guard = self._origin_guard
        chain = guard.resolve_chain(request) if guard.enabled else None
        if chain is None:
            return super().send(request, **kwargs)

        # Check the request before it reaches the adapter.  Activating the
        # chain here also covers redirect hops dispatched recursively by
        # ``Session.send`` and a manual ``session.send(response.next)``.
        chain.check(request.url)
        stamp_chain(request, chain)
        with chain_context(chain):
            response = super().send(request, **kwargs)

        # Let a later ``session.send(response.next)`` reuse the chain that
        # produced the redirect request instead of guessing a new one.
        next_request = getattr(response, "_next", None)
        if next_request is not None and getattr(next_request, CHAIN_ATTR, None) is None:
            stamp_chain(next_request, chain)
        return response

    def request(self, method, url, withhold_token=False, auth=None, **kwargs):
        """Send request with auto refresh token feature (if available)."""
        if self.default_timeout:
            kwargs.setdefault("timeout", self.default_timeout)

        guard = self._origin_guard
        guarded = guard.enabled and not withhold_token and auth is None

        if guarded:
            # The first resource address is validated before the token is
            # inspected or refreshed, so an untrusted origin never triggers
            # a token request.
            chain = guard.make_chain(RESOURCE)
            chain.check(url)
            with chain_context(chain):
                if not self.token:
                    raise MissingTokenError()
                return super().request(method, url, auth=self.token_auth, **kwargs)

        if not withhold_token and auth is None:
            if not self.token:
                raise MissingTokenError()
            auth = self.token_auth
        return super().request(method, url, auth=auth, **kwargs)
