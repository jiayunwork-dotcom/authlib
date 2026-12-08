# ruff: noqa: I001
# The import order below is intentional: httpx compatibility must be loaded
# before anyio so import errors refer to httpx.
import typing
from contextlib import asynccontextmanager
from contextlib import contextmanager
from contextlib import nullcontext

from ._compat import httpx2
from anyio import Lock  # Import after httpx so import errors refer to httpx

from authlib.common.urls import url_decode
from authlib.oauth2.auth import ClientAuth
from authlib.oauth2.auth import TokenAuth
from authlib.oauth2.client import OAuth2Client as _OAuth2Client

from ..base_client import InvalidTokenError
from ..base_client import MissingTokenError
from ..base_client import OAuthError
from ..base_client import UnsupportedTokenTypeError
from ..base_client.origin_guard import RESOURCE
from ..base_client.origin_guard import TOKEN
from ..base_client.origin_guard import OriginGuard
from ..base_client.origin_guard import chain_context
from .utils import HTTPX_CLIENT_KWARGS
from .utils import build_request

USE_CLIENT_DEFAULT = httpx2.USE_CLIENT_DEFAULT
Auth = httpx2.Auth
Request = httpx2.Request
Response = httpx2.Response

__all__ = [
    "OAuth2Auth",
    "OAuth2ClientAuth",
    "AsyncOAuth2Client",
    "OAuth2Client",
]


def _check_url_with_base(client, url):
    """Resolve a possibly relative ``url`` against the client ``base_url``.

    The pre-refresh origin check must inspect the same absolute origin that
    httpx will actually send to.
    """
    base_url = getattr(client, "base_url", None)
    if base_url is not None and getattr(base_url, "scheme", ""):
        try:
            candidate = url if isinstance(url, httpx2.URL) else httpx2.URL(str(url))
            if not candidate.is_absolute_url:
                return base_url.join(candidate)
        except (TypeError, ValueError):
            pass
    return url


class OAuth2Auth(Auth, TokenAuth):
    """Sign requests for OAuth 2.0, currently only bearer token is supported."""

    requires_request_body = True

    def auth_flow(self, request: Request) -> typing.Generator[Request, Response, None]:
        try:
            url, headers, body = self.prepare(
                str(request.url), request.headers, request.content
            )
            headers["Content-Length"] = str(len(body))
            yield build_request(
                url=url, headers=headers, body=body, initial_request=request
            )
        except KeyError as error:
            description = f"Unsupported token_type: {str(error)}"
            raise UnsupportedTokenTypeError(description=description) from error


class OAuth2ClientAuth(Auth, ClientAuth):
    requires_request_body = True

    def auth_flow(self, request: Request) -> typing.Generator[Request, Response, None]:
        url, headers, body = self.prepare(
            request.method, str(request.url), request.headers, request.content
        )
        headers["Content-Length"] = str(len(body))
        yield build_request(
            url=url, headers=headers, body=body, initial_request=request
        )


class AsyncOAuth2Client(_OAuth2Client, httpx2.AsyncClient):
    """Asynchronous OAuth 2.0 client powered by HTTPX2.

    :param credential_origins: Optional dict with exactly the ``resource``
        and ``token`` keys, each mapping to a list of allowed HTTPS origins
        (``https://host[:port]``, ASCII host, case-insensitive, default port
        ``443``). The ``resource`` list bounds bearer-token destinations for
        ``request``/``stream`` and every redirect hop; the ``token`` list
        bounds ``fetch_token``/``refresh_token``, whose redirects are pinned
        to the first origin. Empty lists reject that request class; invalid
        configuration raises ``ValueError``. The config is copied, so later
        mutations do not affect the client. ``None`` (default) keeps the
        historical behaviour; ``withhold_token=True`` and explicit ``auth``
        calls bypass the resource check. Violations raise
        :class:`~authlib.integrations.base_client.OAuthError` with
        ``error="untrusted_origin"`` before the request is sent.
    """

    SESSION_REQUEST_PARAMS = HTTPX_CLIENT_KWARGS

    client_auth_class = OAuth2ClientAuth
    token_auth_class = OAuth2Auth
    oauth_error_class = OAuthError

    def __init__(
        self,
        client_id=None,
        client_secret=None,
        token_endpoint_auth_method=None,
        revocation_endpoint_auth_method=None,
        scope=None,
        redirect_uri=None,
        token=None,
        token_placement="header",
        update_token=None,
        leeway=60,
        credential_origins=None,
        **kwargs,
    ):
        self._origin_guard = OriginGuard(credential_origins)
        #: Defensive copy of the validated ``credential_origins`` config,
        #: or ``None`` when the origin restriction feature is disabled.
        self.credential_origins = self._origin_guard.raw

        # extract httpx2.Client kwargs
        client_kwargs = self._extract_session_request_params(kwargs)
        httpx2.AsyncClient.__init__(self, **client_kwargs)

        # We use a Lock to synchronize coroutines to prevent
        # multiple concurrent attempts to refresh the same token
        self._token_refresh_lock = Lock()

        _OAuth2Client.__init__(
            self,
            session=None,
            client_id=client_id,
            client_secret=client_secret,
            token_endpoint_auth_method=token_endpoint_auth_method,
            revocation_endpoint_auth_method=revocation_endpoint_auth_method,
            scope=scope,
            redirect_uri=redirect_uri,
            token=token,
            token_placement=token_placement,
            update_token=update_token,
            leeway=leeway,
            **kwargs,
        )

    async def send(
        self,
        request: Request,
        *,
        stream: bool = False,
        auth=USE_CLIENT_DEFAULT,
        follow_redirects=USE_CLIENT_DEFAULT,
    ) -> Response:
        """Send a request, binding it to the chain that produced it."""
        guard = self._origin_guard
        chain = guard.resolve_chain(request) if guard.enabled else None
        if chain is None:
            return await super().send(
                request,
                stream=stream,
                auth=auth,
                follow_redirects=follow_redirects,
            )

        with chain_context(chain):
            response = await super().send(
                request,
                stream=stream,
                auth=auth,
                follow_redirects=follow_redirects,
            )
        guard.stamp_next(response, chain)
        return response

    async def _send_single_request(self, request: Request) -> Response:
        # Every hop (initial authenticated request and redirects) passes
        # through here, immediately before the transport is invoked.
        self._origin_guard.enforce(request)
        return await super()._send_single_request(request)

    async def request(
        self, method, url, withhold_token=False, auth=USE_CLIENT_DEFAULT, **kwargs
    ):
        if (
            self._origin_guard.enabled
            and not withhold_token
            and auth is USE_CLIENT_DEFAULT
        ):
            # Validate the first resource address before any token inspection
            # or automatic refresh.
            chain = self._origin_guard.make_chain(RESOURCE)
            chain.check(_check_url_with_base(self, url))
            with chain_context(chain):
                if not self.token:
                    raise MissingTokenError()

                await self.ensure_active_token(self.token)

                auth = self.token_auth
                response = await super().request(method, url, auth=auth, **kwargs)
                self._origin_guard.stamp_next(response, chain)
                return response

        if not withhold_token and auth is USE_CLIENT_DEFAULT:
            if not self.token:
                raise MissingTokenError()

            await self.ensure_active_token(self.token)

            auth = self.token_auth

        return await super().request(method, url, auth=auth, **kwargs)

    @asynccontextmanager
    async def stream(
        self, method, url, withhold_token=False, auth=USE_CLIENT_DEFAULT, **kwargs
    ):
        if (
            self._origin_guard.enabled
            and not withhold_token
            and auth is USE_CLIENT_DEFAULT
        ):
            chain = self._origin_guard.make_chain(RESOURCE)
            chain.check(_check_url_with_base(self, url))
            with chain_context(chain):
                if not self.token:
                    raise MissingTokenError()

                await self.ensure_active_token(self.token)

                auth = self.token_auth
                async with super().stream(method, url, auth=auth, **kwargs) as resp:
                    self._origin_guard.stamp_next(resp, chain)
                    yield resp
            return

        if not withhold_token and auth is USE_CLIENT_DEFAULT:
            if not self.token:
                raise MissingTokenError()

            await self.ensure_active_token(self.token)

            auth = self.token_auth

        async with super().stream(method, url, auth=auth, **kwargs) as resp:
            yield resp

    async def ensure_active_token(self, token):
        async with self._token_refresh_lock:
            if self.token.is_expired(leeway=self.leeway):
                refresh_token = token.get("refresh_token")
                url = self.metadata.get("token_endpoint")
                if refresh_token and url:
                    await self.refresh_token(url, refresh_token=refresh_token)
                elif self.metadata.get("grant_type") == "client_credentials":
                    access_token = token["access_token"]
                    new_token = await self.fetch_token(
                        url, grant_type="client_credentials"
                    )
                    if self.update_token:
                        await self.update_token(new_token, access_token=access_token)
                else:
                    raise InvalidTokenError()

    async def _fetch_token(
        self,
        url,
        body="",
        headers=None,
        auth=USE_CLIENT_DEFAULT,
        method="POST",
        **kwargs,
    ):
        chain_cm = self._token_chain_context()
        with chain_cm:
            if method.upper() == "POST":
                resp = await self.post(
                    url,
                    data=dict(url_decode(body)),
                    headers=headers,
                    auth=auth,
                    **kwargs,
                )
            else:
                if "?" in url:
                    url = "&".join([url, body])
                else:
                    url = "?".join([url, body])
                resp = await self.get(url, headers=headers, auth=auth, **kwargs)

            for hook in self.compliance_hook["access_token_response"]:
                resp = hook(resp)

            return self.parse_response_token(resp)

    async def _refresh_token(
        self,
        url,
        refresh_token=None,
        body="",
        headers=None,
        auth=USE_CLIENT_DEFAULT,
        **kwargs,
    ):
        chain_cm = self._token_chain_context()
        with chain_cm:
            resp = await self.post(
                url, data=dict(url_decode(body)), headers=headers, auth=auth, **kwargs
            )

            for hook in self.compliance_hook["refresh_token_response"]:
                resp = hook(resp)

            token = self.parse_response_token(resp)
            if "refresh_token" not in token:
                self.token["refresh_token"] = refresh_token

            if self.update_token:
                await self.update_token(self.token, refresh_token=refresh_token)

            return self.token

    def _token_chain_context(self):
        """Context manager activating the token-origin chain for a call."""
        if self._origin_guard.enabled:
            return chain_context(self._origin_guard.make_chain(TOKEN))
        return nullcontext()

    def _http_post(
        self, url, body=None, auth=USE_CLIENT_DEFAULT, headers=None, **kwargs
    ):
        return self.post(
            url, data=dict(url_decode(body)), headers=headers, auth=auth, **kwargs
        )


class OAuth2Client(_OAuth2Client, httpx2.Client):
    """Synchronous OAuth 2.0 client powered by HTTPX2.

    :param credential_origins: Optional dict with exactly the ``resource``
        and ``token`` keys, each mapping to a list of allowed HTTPS origins
        (``https://host[:port]``, ASCII host, case-insensitive, default port
        ``443``). The ``resource`` list bounds bearer-token destinations for
        ``request``/``stream`` and every redirect hop; the ``token`` list
        bounds ``fetch_token``/``refresh_token``, whose redirects are pinned
        to the first origin. Empty lists reject that request class; invalid
        configuration raises ``ValueError``. The config is copied, so later
        mutations do not affect the client. ``None`` (default) keeps the
        historical behaviour; ``withhold_token=True`` and explicit ``auth``
        calls bypass the resource check. Violations raise
        :class:`~authlib.integrations.base_client.OAuthError` with
        ``error="untrusted_origin"`` before the request is sent.
    """

    SESSION_REQUEST_PARAMS = HTTPX_CLIENT_KWARGS

    client_auth_class = OAuth2ClientAuth
    token_auth_class = OAuth2Auth
    oauth_error_class = OAuthError

    def __init__(
        self,
        client_id=None,
        client_secret=None,
        token_endpoint_auth_method=None,
        revocation_endpoint_auth_method=None,
        scope=None,
        redirect_uri=None,
        token=None,
        token_placement="header",
        update_token=None,
        credential_origins=None,
        **kwargs,
    ):
        self._origin_guard = OriginGuard(credential_origins)
        #: Defensive copy of the validated ``credential_origins`` config,
        #: or ``None`` when the origin restriction feature is disabled.
        self.credential_origins = self._origin_guard.raw

        # extract httpx2.Client kwargs
        client_kwargs = self._extract_session_request_params(kwargs)
        httpx2.Client.__init__(self, **client_kwargs)

        _OAuth2Client.__init__(
            self,
            session=self,
            client_id=client_id,
            client_secret=client_secret,
            token_endpoint_auth_method=token_endpoint_auth_method,
            revocation_endpoint_auth_method=revocation_endpoint_auth_method,
            scope=scope,
            redirect_uri=redirect_uri,
            token=token,
            token_placement=token_placement,
            update_token=update_token,
            **kwargs,
        )

    @staticmethod
    def handle_error(error_type, error_description):
        raise OAuthError(error_type, error_description)

    def send(
        self,
        request: Request,
        *,
        stream: bool = False,
        auth=USE_CLIENT_DEFAULT,
        follow_redirects=USE_CLIENT_DEFAULT,
    ) -> Response:
        """Send a request, binding it to the chain that produced it."""
        guard = self._origin_guard
        chain = guard.resolve_chain(request) if guard.enabled else None
        if chain is None:
            return super().send(
                request,
                stream=stream,
                auth=auth,
                follow_redirects=follow_redirects,
            )

        with chain_context(chain):
            response = super().send(
                request,
                stream=stream,
                auth=auth,
                follow_redirects=follow_redirects,
            )
        guard.stamp_next(response, chain)
        return response

    def _send_single_request(self, request: Request) -> Response:
        # Every hop (initial authenticated request and redirects) passes
        # through here, immediately before the transport is invoked.
        self._origin_guard.enforce(request)
        return super()._send_single_request(request)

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

    def request(
        self, method, url, withhold_token=False, auth=USE_CLIENT_DEFAULT, **kwargs
    ):
        if (
            self._origin_guard.enabled
            and not withhold_token
            and auth is USE_CLIENT_DEFAULT
        ):
            # Validate the first resource address before any token inspection
            # or automatic refresh.
            chain = self._origin_guard.make_chain(RESOURCE)
            chain.check(_check_url_with_base(self, url))
            with chain_context(chain):
                if not self.token:
                    raise MissingTokenError()

                if not self.ensure_active_token(self.token):
                    raise InvalidTokenError()

                auth = self.token_auth
                response = super().request(method, url, auth=auth, **kwargs)
                self._origin_guard.stamp_next(response, chain)
                return response

        if not withhold_token and auth is USE_CLIENT_DEFAULT:
            if not self.token:
                raise MissingTokenError()

            if not self.ensure_active_token(self.token):
                raise InvalidTokenError()

            auth = self.token_auth

        return super().request(method, url, auth=auth, **kwargs)

    @contextmanager
    def stream(
        self, method, url, withhold_token=False, auth=USE_CLIENT_DEFAULT, **kwargs
    ):
        if (
            self._origin_guard.enabled
            and not withhold_token
            and auth is USE_CLIENT_DEFAULT
        ):
            chain = self._origin_guard.make_chain(RESOURCE)
            chain.check(_check_url_with_base(self, url))
            with chain_context(chain):
                if not self.token:
                    raise MissingTokenError()

                if not self.ensure_active_token(self.token):
                    raise InvalidTokenError()

                auth = self.token_auth
                with super().stream(method, url, auth=auth, **kwargs) as resp:
                    self._origin_guard.stamp_next(resp, chain)
                    yield resp
            return

        if not withhold_token and auth is USE_CLIENT_DEFAULT:
            if not self.token:
                raise MissingTokenError()

            if not self.ensure_active_token(self.token):
                raise InvalidTokenError()

            auth = self.token_auth

        with super().stream(method, url, auth=auth, **kwargs) as resp:
            yield resp
