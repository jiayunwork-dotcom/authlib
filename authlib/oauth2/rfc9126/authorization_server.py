"""Authorization server extension for Pushed Authorization Requests."""

from __future__ import annotations

import time
from collections.abc import Callable

from ..rfc6749 import AuthorizationServer
from ..rfc6749 import OAuth2Error
from ..rfc6749 import OAuth2Request
from .endpoint import FrozenOAuth2Payload
from .endpoint import PushedAuthorizationRequestEndpoint
from .errors import InvalidRequestUriError
from .registry import REQUEST_URI_PREFIX
from .registry import PushedRequestRegistry

__all__ = ["PushedAuthorizationRequests"]

#: OAuth 2.0 authorization request parameters that the client is not allowed
#: to repeat or add when presenting a pushed request reference. Application
#: form fields (e.g. the resource owner identifier) are not OAuth parameters.
_AUTHORIZATION_PARAMETERS = frozenset(
    {
        "response_type",
        "client_id",
        "redirect_uri",
        "scope",
        "state",
        "response_mode",
        "nonce",
        "code_challenge",
        "code_challenge_method",
        "request",
        "request_uri",
        "login_hint",
        "acr_values",
        "prompt",
        "max_age",
        "id_token_hint",
        "ui_locales",
        "claims",
        "claims_locales",
    }
)


class PushedAuthorizationRequests:
    """Authorization server extension implementing :rfc:`9126` Pushed
    Authorization Requests (PAR).

    :param ttl: Lifetime of issued ``request_uri`` references in seconds. Must
        be a positive integer.
    :param clock: Zero-argument callable returning the current time in seconds.
        Defaults to the system clock. Pass a controllable clock in tests.

    Register the extension on an authorization server::

        server.register_grant(AuthorizationCodeGrant, [CodeChallenge(required=True)])
        server.register_extension(PushedAuthorizationRequests(ttl=90))

    Then expose the PAR endpoint::

        @app.route("/par", methods=["POST"])
        def par():
            return server.create_endpoint_response("pushed_authorization")

    The pushed request is validated once at push time with the registered
    authorization code grant, including PKCE and any enabled signed request
    object validation. The consent endpoint then only accepts ``client_id``
    and ``request_uri`` and replays the frozen parameters; the reference is
    consumed when the resource owner grants or denies, and never exposes the
    pushed parameters.

    Storage is in-process on purpose: the reference is single use and an
    authorization decision must exclusively claim it. Deployments with several
    worker processes need a process-local deployment or a custom extension.
    """

    def __init__(self, ttl: int = 90, clock: Callable[[], int] | None = None):
        if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl <= 0:
            raise ValueError("'ttl' must be a positive integer number of seconds.")
        if clock is not None and not callable(clock):
            raise ValueError(
                "'clock' must be a zero-argument callable returning seconds."
            )

        self.ttl = ttl
        self.clock = clock or time.time
        self.registry = PushedRequestRegistry(ttl=ttl, clock=self._clock)

    def _clock(self):
        return int(self.clock())

    def __call__(self, authorization_server: AuthorizationServer):
        authorization_server.register_endpoint(
            PushedAuthorizationRequestEndpoint(authorization_server, self.registry)
        )
        authorization_server.register_hook(
            "before_get_consent_grant", self.resolve_pushed_request
        )
        authorization_server.register_hook(
            "before_create_authorization_response", self.begin_authorization_decision
        )
        authorization_server.register_hook(
            "after_authorization_decision", self.finish_authorization_decision
        )
        authorization_server.register_hook(
            "after_authorization_decision_error", self.fail_authorization_decision
        )

    # -- consent view -----------------------------------------------------

    def resolve_pushed_request(
        self, server: AuthorizationServer, request: OAuth2Request
    ):
        """Replace the consent request parameters with the pushed ones.

        Only ``client_id`` and ``request_uri`` may be sent to the consent
        endpoint. Rendering the consent page does not consume the reference.
        """
        request_uri = self._request_uri(request)
        if request_uri is None:
            return

        self._validate_consent_parameters(request)
        pushed_request = self.registry.resolve(request_uri, request.payload.client_id)
        request.pushed_authorization_request = pushed_request
        self._apply_pushed_request(request, pushed_request)

    # -- authorization decision ------------------------------------------

    def begin_authorization_decision(
        self,
        server: AuthorizationServer,
        request: OAuth2Request,
        grant_user=None,
        grant=None,
    ):
        """Claim the reference before processing the grant or denial.

        The claim passes only while the clock is still below the issue time
        plus the TTL. The decision keeps the reference exclusively until the
        authorization code is stored or the denial is processed, even if the
        TTL elapses in the meantime.
        """
        # The grant carries the request validated for the consent view; prefer
        # it so a direct call with a separate request still uses the reference.
        source = grant.request if grant is not None else request
        pushed_request = getattr(source, "pushed_authorization_request", None)
        if pushed_request is None:
            request_uri = self._request_uri(source)
            if request_uri is None:
                return
            self._validate_consent_parameters(source)
            pushed_request = self.registry.claim(request_uri, source.payload.client_id)
            source.pushed_authorization_request = pushed_request
            self._apply_pushed_request(source, pushed_request)
            return

        # A grant created from the consent view carries the reference; claim
        # it now, re-checking the TTL at decision time.
        self.registry.claim(pushed_request.request_uri, pushed_request.client_id)

    def finish_authorization_decision(
        self,
        server: AuthorizationServer,
        request: OAuth2Request,
        grant_user=None,
        grant=None,
        response=None,
    ):
        """Consume the reference after a successful grant or a denial."""
        pushed_request = getattr(request, "pushed_authorization_request", None)
        if pushed_request is not None:
            self.registry.consume(pushed_request)

    def fail_authorization_decision(
        self,
        server: AuthorizationServer,
        request: OAuth2Request,
        grant_user=None,
        grant=None,
        error: OAuth2Error | None = None,
    ):
        """Release the reference when the decision failed before consuming it.

        A denial is an OAuth2 error handled by the server and still consumes
        the reference in :meth:`finish_authorization_decision`. Errors raised
        by the storage callback before it commits are propagated unchanged and
        release the reference so another decision can use it while valid.
        """
        pushed_request = getattr(request, "pushed_authorization_request", None)
        if pushed_request is not None and pushed_request.processing:
            self.registry.release(pushed_request)

    # -- helpers ----------------------------------------------------------

    @staticmethod
    def _request_uri(request: OAuth2Request):
        request_uri = request.payload.data.get("request_uri")
        if request_uri and request_uri.startswith(REQUEST_URI_PREFIX):
            return request_uri
        return None

    @staticmethod
    def _validate_consent_parameters(request: OAuth2Request):
        # RFC 9126 §5: the authorization request at the consent endpoint only
        # contains client_id and request_uri. OAuth parameters live in the
        # query string; framework form values (e.g. user_id) are ignored.
        query = request.args
        if set(query.keys()) != {"client_id", "request_uri"}:
            raise InvalidRequestUriError()
        for key in ("client_id", "request_uri"):
            if len(query.getlist(key)) != 1:
                raise InvalidRequestUriError()

        # OAuth parameters smuggled through the request body are rejected as
        # well. Unknown application fields are not OAuth parameters.
        for key in request.form.keys():
            if key in _AUTHORIZATION_PARAMETERS:
                raise InvalidRequestUriError()

    @staticmethod
    def _apply_pushed_request(request: OAuth2Request, pushed_request):
        request.payload = FrozenOAuth2Payload(
            pushed_request.data, pushed_request.datalist
        )
        request.scope = pushed_request.scope
