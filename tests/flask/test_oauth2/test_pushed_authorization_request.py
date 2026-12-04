import json
import threading

import pytest

from authlib.common.security import generate_token
from authlib.common.urls import add_params_to_uri
from authlib.common.urls import url_decode
from authlib.common.urls import urlparse
from authlib.oauth2.rfc6749 import grants
from authlib.oauth2.rfc7636 import CodeChallenge
from authlib.oauth2.rfc7636 import create_s256_code_challenge
from authlib.oauth2.rfc9126 import REQUEST_URI_PREFIX
from authlib.oauth2.rfc9126 import InvalidRequestUriError
from authlib.oauth2.rfc9126 import PushedAuthorizationRequests

from .models import CodeGrantMixin
from .models import save_authorization_code
from .oauth2_server import create_basic_header


class AuthorizationCodeGrant(CodeGrantMixin, grants.AuthorizationCodeGrant):
    TOKEN_ENDPOINT_AUTH_METHODS = ["client_secret_basic", "client_secret_post", "none"]

    def save_authorization_code(self, code, request):
        return save_authorization_code(code, request)


@pytest.fixture(autouse=True)
def server(server, app):
    server.register_grant(AuthorizationCodeGrant, [CodeChallenge(required=True)])

    @app.route("/par", methods=["GET", "POST"])
    def par():
        return server.create_endpoint_response("pushed_authorization")

    return server


@pytest.fixture(autouse=True)
def client(client, db):
    client.set_client_metadata(
        {
            "redirect_uris": ["https://client.test"],
            "scope": "profile address",
            "token_endpoint_auth_method": "client_secret_basic",
            "response_types": ["code"],
            "grant_types": ["authorization_code"],
        }
    )
    db.session.add(client)
    db.session.commit()
    return client


def push(test_client, **extra):
    data = {
        "response_type": "code",
        "client_id": "client-id",
        "redirect_uri": "https://client.test",
        "scope": "profile",
        "state": "par-state",
    }
    data.update(extra)
    return test_client.post(
        "/par",
        data=data,
        headers=create_basic_header("client-id", "client-secret"),
    )


def consent_url(request_uri):
    return add_params_to_uri(
        "/oauth/authorize",
        {"client_id": "client-id", "request_uri": request_uri},
    )


def test_invalid_ttl():
    with pytest.raises(ValueError):
        PushedAuthorizationRequests(ttl=0)
    with pytest.raises(ValueError):
        PushedAuthorizationRequests(ttl=-5)
    with pytest.raises(ValueError):
        PushedAuthorizationRequests(ttl=1.5)
    with pytest.raises(ValueError):
        PushedAuthorizationRequests(ttl=True)
    with pytest.raises(ValueError):
        PushedAuthorizationRequests(clock=1234)


def test_push_success_returns_reference(test_client, server):
    server.register_extension(PushedAuthorizationRequests(ttl=90))
    rv = push(test_client)
    assert rv.status_code == 201
    payload = json.loads(rv.data)
    assert payload["expires_in"] == 90
    assert payload["request_uri"].startswith(REQUEST_URI_PREFIX)
    # Pushed parameters must never be echoed back.
    assert "par-state" not in rv.get_data(as_text=True)


def test_push_requires_basic_authentication(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    rv = test_client.post(
        "/par",
        data={"response_type": "code", "client_id": "client-id"},
    )
    assert rv.status_code == 401
    assert json.loads(rv.data)["error"] == "invalid_client"

    rv = test_client.post(
        "/par",
        data={"response_type": "code", "client_id": "client-id"},
        headers=create_basic_header("client-id", "wrong-secret"),
    )
    assert rv.status_code == 401


def test_push_rejects_get(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    rv = test_client.get("/par")
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request"


def test_push_rejects_request_uri_parameter(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    rv = push(
        test_client,
        request_uri="urn:ietf:params:oauth:request_uri:existing",
    )
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request"


def test_push_rejects_duplicate_parameters(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    headers = create_basic_header("client-id", "client-secret")
    headers["Content-Type"] = "application/x-www-form-urlencoded"
    rv = test_client.post(
        "/par",
        data=(
            "response_type=code&client_id=client-id&client_id=client-id"
            "&redirect_uri=https%3A%2F%2Fclient.test"
        ),
        headers=headers,
    )
    assert rv.status_code == 400
    payload = json.loads(rv.data)
    assert payload["error"] == "invalid_request"
    assert "Multiple 'client_id'" in payload["error_description"]


def test_push_client_id_mismatch(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    rv = push(test_client, client_id="other-client")
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request"


def test_push_only_accepts_authorization_code_requests(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    rv = push(test_client, response_type="token")
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "unsupported_response_type"


def test_push_rejects_invalid_redirect_uri(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    rv = push(test_client, redirect_uri="https://evil.test")
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request"


def test_push_validates_pkce(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    # CodeChallenge(required=True): a malformed challenge is rejected at push.
    rv = push(test_client, code_challenge="too-short")
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request"


def test_consent_with_reference(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    request_uri = json.loads(push(test_client).data)["request_uri"]
    rv = test_client.get(consent_url(request_uri))
    assert rv.status_code == 200
    assert rv.data == b"ok"


def test_consent_unknown_reference(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    rv = test_client.get(consent_url(REQUEST_URI_PREFIX + "unknown"))
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request_uri"


def test_consent_client_mismatch(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    request_uri = json.loads(push(test_client).data)["request_uri"]
    url = add_params_to_uri(
        "/oauth/authorize",
        {"client_id": "other-client", "request_uri": request_uri},
    )
    rv = test_client.get(url)
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request_uri"


@pytest.mark.parametrize(
    "extra_query",
    [
        "&state=s",
        "&response_type=code",
        "&scope=profile",
        "&foo=bar",
    ],
)
def test_consent_rejects_extra_parameters(test_client, server, extra_query):
    server.register_extension(PushedAuthorizationRequests())
    request_uri = json.loads(push(test_client).data)["request_uri"]
    url = consent_url(request_uri) + extra_query
    rv = test_client.get(url)
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request_uri"


def test_consent_rejects_missing_client_id(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    request_uri = json.loads(push(test_client).data)["request_uri"]
    rv = test_client.get("/oauth/authorize?request_uri=" + request_uri)
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request_uri"


def test_consent_rejects_duplicate_parameters(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    request_uri = json.loads(push(test_client).data)["request_uri"]
    url = (
        "/oauth/authorize?client_id=client-id&request_uri="
        + request_uri
        + "&request_uri="
        + request_uri
    )
    rv = test_client.get(url)
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request_uri"


def test_consent_rejects_oauth_parameters_in_form(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    request_uri = json.loads(push(test_client).data)["request_uri"]
    url = consent_url(request_uri)
    # Framework values are accepted, OAuth parameters in the body are not.
    rv = test_client.post(url, data={"user_id": "1", "state": "injected"})
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request_uri"

    rv = test_client.post(url, data={"user_id": "1", "code_challenge": "x"})
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request_uri"


def test_consent_does_not_consume_reference(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    request_uri = json.loads(push(test_client).data)["request_uri"]
    url = consent_url(request_uri)
    # Rendering the consent page repeatedly keeps the reference usable.
    for _ in range(3):
        rv = test_client.get(url)
        assert rv.data == b"ok"

    rv = test_client.post(url, data={"user_id": "1"})
    assert rv.status_code == 302
    assert "code=" in rv.location


def test_consent_uses_frozen_state(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    request_uri = json.loads(push(test_client).data)["request_uri"]
    rv = test_client.post(consent_url(request_uri), data={"user_id": "1"})
    params = dict(url_decode(urlparse.urlparse(rv.location).query))
    assert params["state"] == "par-state"


def test_pushed_scope_and_redirect_are_frozen(test_client, server):
    extension = PushedAuthorizationRequests()
    server.register_extension(extension)
    request_uri = json.loads(
        push(
            test_client,
            redirect_uri="https://client.test",
            scope="profile",
            state="frozen",
        ).data
    )["request_uri"]
    stored = extension.registry.resolve(request_uri, "client-id")
    assert stored.data["redirect_uri"] == "https://client.test"
    assert stored.scope == "profile"
    assert stored.data["state"] == "frozen"
    # The reference itself does not reveal any pushed parameters.
    assert "frozen" not in request_uri
    assert "profile" not in request_uri


def test_grant_consumes_reference(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    request_uri = json.loads(push(test_client).data)["request_uri"]
    url = consent_url(request_uri)
    rv = test_client.post(url, data={"user_id": "1"})
    assert "code=" in rv.location

    rv = test_client.get(url)
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request_uri"


def test_denial_consumes_reference(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    request_uri = json.loads(push(test_client).data)["request_uri"]
    url = consent_url(request_uri)
    rv = test_client.post(url)
    assert rv.status_code == 302
    assert "error=access_denied" in rv.location

    rv = test_client.get(url)
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request_uri"


def test_expired_reference_rejected(test_client, server):
    current = [1000]
    server.register_extension(
        PushedAuthorizationRequests(ttl=10, clock=lambda: current[0])
    )

    request_uri = json.loads(push(test_client).data)["request_uri"]
    url = consent_url(request_uri)
    # Still valid: consent renders.
    assert test_client.get(url).data == b"ok"

    current[0] = 1009
    assert test_client.get(url).data == b"ok"

    # The clock reaches issued_at + ttl at decision time.
    current[0] = 1010
    rv = test_client.post(url, data={"user_id": "1"})
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request_uri"

    # Expired references stay rejected on the consent view too.
    rv = test_client.get(url)
    assert json.loads(rv.data)["error"] == "invalid_request_uri"


def test_ttl_rechecked_for_grant_reused_later(test_client, app, server):
    """A grant obtained from the consent view still re-checks the TTL when
    the decision is processed later with the grant passed explicitly."""
    current = [1000]
    extension = PushedAuthorizationRequests(ttl=10, clock=lambda: current[0])
    server.register_extension(extension)
    request_uri = json.loads(push(test_client).data)["request_uri"]
    url = consent_url(request_uri)
    assert extension.registry.resolve(request_uri, "client-id").issued_at == 1000

    # A fresh consent grant at 1009 passes, but the decision lands at 1010:
    # the claim re-checks the TTL even though the grant was already built.
    current[0] = 1009
    with app.test_request_context(f"GET {url}", base_url="https://server.test"):
        grant = server.get_consent_grant()
        assert grant is not None

        current[0] = 1010
        with pytest.raises(Exception) as exc_info:
            server.create_authorization_response(grant=grant, grant_user=None)
        assert exc_info.value.error == "invalid_request_uri"

    # Re-push: a new reference within its TTL allows a valid decision.
    current[0] = 1000
    request_uri = json.loads(push(test_client).data)["request_uri"]
    url = consent_url(request_uri)
    with app.test_request_context(f"GET {url}", base_url="https://server.test"):
        grant = server.get_consent_grant()
        response = server.create_authorization_response(grant=grant, grant_user=None)
        assert response.status_code == 302
        assert "error=access_denied" in response.location


def test_decision_expiring_while_saving_code_still_completes(
    test_client, server, monkeypatch
):
    current = [1000]
    server.register_extension(
        PushedAuthorizationRequests(ttl=10, clock=lambda: current[0])
    )
    request_uri = json.loads(push(test_client).data)["request_uri"]
    url = consent_url(request_uri)

    grant_cls = server._authorization_grants[0][0]
    original_save = grant_cls.save_authorization_code

    def slow_save(self, code, request):
        # The reference expires while the code is being stored.
        current[0] = 1010
        return original_save(self, code, request)

    monkeypatch.setattr(grant_cls, "save_authorization_code", slow_save)

    rv = test_client.post(url, data={"user_id": "1"})
    assert rv.status_code == 302
    assert "code=" in rv.location


def test_storage_failure_releases_reference(test_client, server, monkeypatch):
    current = [1000]
    server.register_extension(
        PushedAuthorizationRequests(ttl=10, clock=lambda: current[0])
    )
    request_uri = json.loads(push(test_client).data)["request_uri"]
    url = consent_url(request_uri)

    grant_cls = server._authorization_grants[0][0]

    def failing_save(self, code, request):
        raise RuntimeError("database is down")

    monkeypatch.setattr(grant_cls, "save_authorization_code", failing_save)

    with pytest.raises(RuntimeError, match="database is down"):
        test_client.post(url, data={"user_id": "1"})

    # The reference is released and still within its TTL, so a new decision
    # can complete.
    monkeypatch.undo()
    rv = test_client.post(url, data={"user_id": "1"})
    assert "code=" in rv.location


def test_exclusive_decision_blocks_other_decisions(test_client, server, monkeypatch):
    server.register_extension(PushedAuthorizationRequests(ttl=60))
    request_uri = json.loads(push(test_client).data)["request_uri"]
    url = consent_url(request_uri)

    grant_cls = server._authorization_grants[0][0]
    original_save = grant_cls.save_authorization_code
    gate = []

    def blocking_save(self, code, request):
        gate.append(True)
        while not getattr(blocking_save, "release", False):
            pass
        return original_save(self, code, request)

    monkeypatch.setattr(grant_cls, "save_authorization_code", blocking_save)

    first_result = []

    def first_decision():
        first_result.append(test_client.post(url, data={"user_id": "1"}))

    thread = threading.Thread(target=first_decision)
    thread.start()
    while not gate:
        pass

    # While the first decision holds the reference, a second one is rejected.
    rv = test_client.post(url, data={"user_id": "1"})
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request_uri"

    blocking_save.release = True
    thread.join()
    assert "code=" in first_result[0].location


def test_registry_claim_is_exclusive_and_single_use():
    from authlib.oauth2.rfc9126 import PushedRequestRegistry

    current = [100]
    registry = PushedRequestRegistry(ttl=10, clock=lambda: current[0])
    first = registry.create("client-id", {"a": 1}, {"a": [1]}, "profile")
    second = registry.create("client-id", {"b": 2}, {"b": [2]}, "profile")

    # Rendering the consent view never consumes or locks the reference.
    registry.resolve(first.request_uri, "client-id")
    registry.resolve(first.request_uri, "client-id")

    claimed = registry.claim(first.request_uri, "client-id")
    # The same reference cannot be claimed again while the decision runs.
    with pytest.raises(InvalidRequestUriError):
        registry.claim(first.request_uri, "client-id")
    # A different reference is unaffected by the ongoing decision.
    other = registry.claim(second.request_uri, "client-id")
    registry.consume(other)

    # A storage failure rolls the claim back; the reference is reusable.
    registry.release(claimed)
    registry.claim(first.request_uri, "client-id")
    registry.release(claimed)

    # A decision starting exactly at issued_at + ttl is rejected: the clock
    # must be strictly earlier than the issue second plus the TTL.
    current[0] = 109
    registry.claim(first.request_uri, "client-id")
    registry.release(claimed)
    current[0] = 110
    with pytest.raises(InvalidRequestUriError):
        registry.claim(first.request_uri, "client-id")

    # Expired references are rejected at the consent view as well.
    with pytest.raises(InvalidRequestUriError):
        registry.resolve(first.request_uri, "client-id")
    with pytest.raises(InvalidRequestUriError):
        registry.resolve(second.request_uri, "client-id")

    # A consumed reference cannot be reused even before wall-clock expiry.
    current[0] = 105
    fresh = registry.create("client-id", {}, {}, None)
    claimed_fresh = registry.claim(fresh.request_uri, "client-id")
    registry.consume(claimed_fresh)
    with pytest.raises(InvalidRequestUriError):
        registry.resolve(fresh.request_uri, "client-id")


def test_full_flow_with_pkce(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    code_verifier = generate_token(48)
    code_challenge = create_s256_code_challenge(code_verifier)
    rv = push(
        test_client,
        code_challenge=code_challenge,
        code_challenge_method="S256",
    )
    request_uri = json.loads(rv.data)["request_uri"]
    rv = test_client.post(consent_url(request_uri), data={"user_id": "1"})
    params = dict(url_decode(urlparse.urlparse(rv.location).query))
    code = params["code"]

    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://client.test",
            "code_verifier": code_verifier,
        },
        headers=create_basic_header("client-id", "client-secret"),
    )
    assert "access_token" in json.loads(rv.data)


def test_regular_authorization_request_still_works(test_client, server):
    server.register_extension(PushedAuthorizationRequests())
    authorize_url = (
        "/oauth/authorize?response_type=code&client_id=client-id"
        "&redirect_uri=https%3A%2F%2Fclient.test"
    )
    rv = test_client.get(authorize_url)
    assert rv.data == b"ok"
    rv = test_client.post(authorize_url, data={"user_id": "1"})
    assert "code=" in rv.location


def test_non_par_request_uri_follows_normal_flow(test_client, server):
    """A request_uri outside the PAR namespace is not intercepted by PAR."""
    server.register_extension(PushedAuthorizationRequests())
    authorize_url = (
        "/oauth/authorize?response_type=code&client_id=client-id"
        "&redirect_uri=https%3A%2F%2Fclient.test"
        "&request_uri=https%3A%2F%2Fother.test%2Fobject"
    )
    # No JAR extension is registered: the plain authorization grant still runs.
    rv = test_client.get(authorize_url)
    assert rv.data == b"ok"


def test_par_works_with_issuer_parameter_extension(test_client, server):
    from authlib.oauth2.rfc9207 import IssuerParameter

    class LocalIssuerParameter(IssuerParameter):
        def get_issuer(self):
            return "https://server.test"

    server.register_extension(PushedAuthorizationRequests())
    server.register_extension(LocalIssuerParameter())
    request_uri = json.loads(push(test_client).data)["request_uri"]
    rv = test_client.post(consent_url(request_uri), data={"user_id": "1"})
    assert rv.status_code == 302
    assert "code=" in rv.location
    assert "iss=https%3A%2F%2Fserver.test" in rv.location


def test_jar_request_object_validated_at_push(test_client, server):
    """Signed request validation enabled on the server runs at push time."""
    from joserfc import jwk
    from joserfc import jwt

    from authlib.oauth2 import rfc9101
    from tests.util import read_file_path

    class JWTAuthenticationRequest(rfc9101.JWTAuthenticationRequest):
        def resolve_client_public_key(self, client):
            return read_file_path("jwk_public.json")

        def get_server_metadata(self):
            return {"require_signed_request_object": True}

        def get_client_require_signed_request_object(self, client):
            return True

    # PAR is registered first so it restores the frozen parameters before the
    # signed request extension inspects the reference.
    server.register_extension(PushedAuthorizationRequests())
    server.register_extension(JWTAuthenticationRequest())

    payload = {"response_type": "code", "client_id": "client-id"}
    request_obj = jwt.encode(
        {"alg": "RS256"},
        payload,
        jwk.import_key(read_file_path("jwk_private.json")),
    )
    rv = push(test_client, request=request_obj)
    assert rv.status_code == 201
    request_uri = json.loads(rv.data)["request_uri"]

    rv = test_client.post(consent_url(request_uri), data={"user_id": "1"})
    assert "code=" in rv.location
