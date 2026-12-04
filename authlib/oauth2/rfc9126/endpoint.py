"""Pushed Authorization Request endpoint, :rfc:`9126`."""

from __future__ import annotations

from authlib.consts import default_json_headers

from ..rfc6749 import InvalidRequestError
from ..rfc6749 import OAuth2Error
from ..rfc6749 import OAuth2Request
from ..rfc6749 import UnsupportedResponseTypeError
from ..rfc6749.requests import BasicOAuth2Payload
from .registry import PushedRequestRegistry


class FrozenOAuth2Payload(BasicOAuth2Payload):
    """Immutable snapshot of the parameters validated at push time."""

    def __init__(self, payload, datalist=None):
        super().__init__(payload)
        if datalist is not None:
            self._datalist = {key: list(values) for key, values in datalist.items()}


class PushedAuthorizationRequestEndpoint:
    """Endpoint receiving the pushed authorization request.

    It is registered on the authorization server by
    :class:`~authlib.oauth2.rfc9126.PushedAuthorizationRequests` and answers
    ``POST`` requests authenticated with ``client_secret_basic``. Only
    authorization code requests are accepted; PKCE and signed request object
    validation run exactly as on the regular authorization endpoint because the
    registered authorization grant validates the request before it is stored.
    """

    #: Endpoint name used with ``server.create_endpoint_response``.
    ENDPOINT_NAME = "pushed_authorization"

    #: :rfc:`9126#section-2` mandates confidential client authentication.
    CLIENT_AUTH_METHODS = ["client_secret_basic"]

    def __init__(self, server, registry: PushedRequestRegistry):
        self.server = server
        self.registry = registry

    def create_endpoint_request(self, request):
        return self.server.create_oauth2_request(request)

    def __call__(self, request):
        return self.create_endpoint_response(request)

    def create_endpoint_response(self, request: OAuth2Request):
        if request.method != "POST":
            raise InvalidRequestError(
                "The pushed authorization request endpoint only accepts POST."
            )

        client = self.server.authenticate_client(
            request, self.CLIENT_AUTH_METHODS, self.ENDPOINT_NAME
        )
        request.client = client

        data = dict(request.payload.data)
        datalist = request.payload.datalist

        # RFC 6749 §3.1 / RFC 9126 §2.1: request and response parameters MUST
        # NOT be included more than once. Check the raw form before any
        # extension (e.g. JAR) replaces the payload.
        for parameter in (
            "response_type",
            "client_id",
            "redirect_uri",
            "scope",
            "state",
            "request_uri",
        ):
            if len(datalist.get(parameter, [])) > 1:
                raise InvalidRequestError(
                    f"Multiple '{parameter}' in request.", state=data.get("state")
                )

        # RFC 9126 §2.3: request_uri is not allowed in a pushed request.
        if "request_uri" in data:
            raise InvalidRequestError(
                "The 'request_uri' parameter is not allowed in a pushed "
                "authorization request.",
                state=data.get("state"),
            )

        body_client_id = data.get("client_id")
        if body_client_id is None:
            data["client_id"] = client.get_client_id()
        elif body_client_id != client.get_client_id():
            raise InvalidRequestError(
                "The 'client_id' parameter does not match the authenticated client.",
                state=data.get("state"),
            )

        # Validate through the registered authorization grant. The JAR
        # extension hook replaces the payload when a signed request object is
        # present, and grant extensions such as PKCE run their own hooks.
        pushed_request = OAuth2Request(
            request.method, request.uri, headers=request.headers
        )
        pushed_request.payload = FrozenOAuth2Payload(data, datalist)
        pushed_request.client = client

        try:
            grant = self.server.get_authorization_grant(pushed_request)
            # RFC 9126 §2: PAR only supports authorization code requests.
            if pushed_request.payload.response_type != "code":
                raise UnsupportedResponseTypeError(pushed_request.payload.response_type)
            grant.validate_no_multiple_request_parameter(pushed_request)
            grant.validate_consent_request()
        except OAuth2Error as error:
            # The PAR endpoint is a backend API call: errors are returned as
            # JSON and must never redirect the user agent.
            error.redirect_uri = None
            raise

        stored = self.registry.create(
            client_id=client.get_client_id(),
            data=pushed_request.payload.data,
            datalist=pushed_request.payload.datalist,
            scope=pushed_request.scope,
        )
        body = {
            "request_uri": stored.request_uri,
            "expires_in": stored.ttl,
        }
        return 201, body, default_json_headers
