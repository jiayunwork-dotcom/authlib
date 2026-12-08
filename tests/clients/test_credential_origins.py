import asyncio
import json
import time
from urllib.parse import urlsplit

import httpx2
import pytest
import requests

from authlib.integrations.base_client.origin_guard import normalize_origin
from authlib.integrations.httpx_client import AsyncOAuth2Client
from authlib.integrations.httpx_client import OAuth2Client
from authlib.integrations.httpx_client import OAuthError as HttpxOAuthError
from authlib.integrations.requests_client import OAuth2Session
from authlib.integrations.requests_client import OAuthError as RequestsOAuthError

VALID_TOKEN = {
    "token_type": "Bearer",
    "access_token": "a",
    "refresh_token": "b",
    "expires_in": "3600",
    "expires_at": int(time.time()) + 3600,
}

EXPIRED_TOKEN = {
    "token_type": "Bearer",
    "access_token": "old",
    "refresh_token": "b",
    "expires_at": 100,
}

NEW_TOKEN = {
    "token_type": "Bearer",
    "access_token": "a",
    "refresh_token": "b",
    "expires_in": "3600",
    "expires_at": int(time.time()) + 3600,
}

RESOURCE_CONFIG = {
    "resource": ["https://resource.test"],
    "token": ["https://token.test"],
}


def assert_untrusted(exc_info):
    assert exc_info.value.error == "untrusted_origin"


# ---------------------------------------------------------------------------
# Configuration validation and copying
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_config",
    [
        "https://resource.test",
        ["https://resource.test"],
        ("https://resource.test",),
        {"resource": ["https://resource.test"]},
        {"token": ["https://token.test"]},
        {"resource": [], "token": [], "extra": ["https://x.test"]},
        {"resource": "https://resource.test", "token": []},
        {"resource": ("https://resource.test",), "token": []},
        {"resource": ["http://resource.test"], "token": []},
        {"resource": ["ftp://resource.test"], "token": []},
        {"resource": ["https://resource.test/path"], "token": []},
        {"resource": ["https://resource.test?x=1"], "token": []},
        {"resource": ["https://resource.test#frag"], "token": []},
        {"resource": ["https://user@resource.test"], "token": []},
        {"resource": ["https://user:pass@resource.test"], "token": []},
        {"resource": ["https://resource.test:bad"], "token": []},
        {"resource": ["https://resource.test:99999"], "token": []},
        {"resource": ["https://例え.test"], "token": []},
        {"resource": [123], "token": []},
        {},
        None,  # None is valid (disabled); replaced below via separate test
    ],
)
@pytest.mark.parametrize("client_cls", [OAuth2Session, OAuth2Client, AsyncOAuth2Client])
def test_invalid_credential_origins_raises_value_error(client_cls, bad_config):
    if bad_config is None:
        # None is the disabled default and must construct fine.
        client_cls("foo", credential_origins=None)
        return
    with pytest.raises(ValueError):
        client_cls("foo", credential_origins=bad_config)


@pytest.mark.parametrize(
    "raw, canonical",
    [
        ("https://resource.test", "https://resource.test:443"),
        ("https://Resource.Test", "https://resource.test:443"),
        ("https://resource.test:443", "https://resource.test:443"),
        ("https://resource.test:8443", "https://resource.test:8443"),
        ("https://localhost", "https://localhost:443"),
        ("https://127.0.0.1:9000", "https://127.0.0.1:9000"),
        ("https://[::1]:8443", "https://[::1]:8443"),
        ("https://xn--fsq.com", "https://xn--fsq.com:443"),
        ("https://resource.test/", "https://resource.test:443"),
    ],
)
def test_normalize_origin(raw, canonical):
    assert normalize_origin(raw) == canonical


@pytest.mark.parametrize("client_cls", [OAuth2Session, OAuth2Client, AsyncOAuth2Client])
def test_empty_lists_are_valid_and_copied(client_cls):
    config = {"resource": [], "token": []}
    client = client_cls("foo", credential_origins=config)
    assert client.credential_origins == {"resource": [], "token": []}
    assert client._origin_guard.enabled is True
    assert client._origin_guard.resource_origins == frozenset()
    assert client._origin_guard.token_origins == frozenset()
    if hasattr(client, "close"):
        client.close()


@pytest.mark.parametrize("client_cls", [OAuth2Session, OAuth2Client, AsyncOAuth2Client])
def test_config_dict_and_lists_are_defensively_copied(client_cls):
    config = {
        "resource": ["https://resource.test"],
        "token": ["https://token.test"],
    }
    client = client_cls("foo", token=VALID_TOKEN, credential_origins=config)

    # Mutate the caller's objects after construction.
    config["resource"].append("https://evil.test")
    config["token"].append("https://evil.test")
    config["resource"][0] = "https://changed.test"
    config["extra"] = ["https://extra.test"]
    del config["token"]

    assert client.credential_origins == {
        "resource": ["https://resource.test"],
        "token": ["https://token.test"],
    }
    assert client._origin_guard.resource_origins == frozenset(
        {"https://resource.test:443"}
    )
    assert client._origin_guard.token_origins == frozenset({"https://token.test:443"})
    if hasattr(client, "close"):
        client.close()


# ---------------------------------------------------------------------------
# Requests client helpers and tests
# ---------------------------------------------------------------------------


class _FakeAdapter(requests.adapters.BaseAdapter):
    """Adapter that dispatches PreparedRequests to a handler without network."""

    def __init__(self, handler):
        self.handler = handler
        self.requests = []

    def send(
        self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None
    ):
        self.requests.append(request)
        response = self.handler(request)
        response.request = request
        return response

    def close(self):
        pass


def requests_response(status_code=200, body=None, headers=None, url=None):
    response = requests.Response()
    response.status_code = status_code
    if isinstance(body, (dict, list)):
        response._content = json.dumps(body).encode()
        response.headers["Content-Type"] = "application/json"
    elif body is not None:
        response._content = body.encode() if isinstance(body, str) else body
    else:
        response._content = b""
    for key, value in (headers or {}).items():
        response.headers[key] = value
    response.url = url or "https://example.test/"
    return response


def mount_fake_adapter(session, handler):
    adapter = _FakeAdapter(handler)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return adapter


def path_of(url):
    return urlsplit(url).path


def test_requests_resource_allow_and_deny():
    seen = []

    def handler(request):
        seen.append(request.url)
        return requests_response(200, {"ok": True}, url=request.url)

    with OAuth2Session(
        "foo", token=VALID_TOKEN, credential_origins=RESOURCE_CONFIG
    ) as sess:
        adapter = mount_fake_adapter(sess, handler)

        response = sess.get("https://resource.test/user")
        assert response.json() == {"ok": True}
        assert response.request.headers["Authorization"] == "Bearer a"
        assert seen == ["https://resource.test/user"]
        assert adapter.requests[0].headers["Authorization"] == "Bearer a"

        with pytest.raises(RequestsOAuthError) as exc_info:
            sess.get("https://evil.test/user")
        assert_untrusted(exc_info)
        # The denied request never reached the adapter.
        assert seen == ["https://resource.test/user"]

        with pytest.raises(RequestsOAuthError) as exc_info:
            sess.get("http://resource.test/user")
        assert_untrusted(exc_info)

        with pytest.raises(RequestsOAuthError) as exc_info:
            sess.get("https://user:pass@resource.test/user")
        assert_untrusted(exc_info)


def test_requests_host_case_and_default_port_match():
    def handler(request):
        return requests_response(200, {"ok": True}, url=request.url)

    config = {
        "resource": ["https://Resource.Example:443"],
        "token": [],
    }
    with OAuth2Session("foo", token=VALID_TOKEN, credential_origins=config) as sess:
        mount_fake_adapter(sess, handler)
        response = sess.get("https://resource.example/")
        assert response.status_code == 200


def test_requests_empty_resource_list_rejects_all():
    with OAuth2Session(
        "foo", token=VALID_TOKEN, credential_origins={"resource": [], "token": []}
    ) as sess:
        mount_fake_adapter(sess, lambda r: requests_response(200, url=r.url))
        with pytest.raises(RequestsOAuthError) as exc_info:
            sess.get("https://resource.test/")
        assert_untrusted(exc_info)


def test_requests_redirect_hops_are_checked():
    def handler(request):
        path = path_of(request.url)
        if path == "/start":
            return requests_response(
                302, headers={"Location": "https://resource.test/next"}, url=request.url
            )
        if path == "/next":
            assert request.headers.get("Authorization") == "Bearer a"
            return requests_response(200, {"path": "next"}, url=request.url)
        if path == "/cross":
            return requests_response(
                302, headers={"Location": "https://evil.test/next"}, url=request.url
            )
        raise AssertionError(f"unexpected request: {request.url}")

    config = {"resource": ["https://resource.test"], "token": []}
    with OAuth2Session("foo", token=VALID_TOKEN, credential_origins=config) as sess:
        mount_fake_adapter(sess, handler)

        response = sess.get("https://resource.test/start")
        assert response.json() == {"path": "next"}

        with pytest.raises(RequestsOAuthError) as exc_info:
            sess.get("https://resource.test/cross")
        assert_untrusted(exc_info)


def test_requests_redirect_to_non_https_or_userinfo_rejected():
    def handler(request):
        return requests_response(
            302, headers={"Location": "http://resource.test/next"}, url=request.url
        )

    with OAuth2Session(
        "foo",
        token=VALID_TOKEN,
        credential_origins={"resource": ["https://resource.test"], "token": []},
    ) as sess:
        mount_fake_adapter(sess, handler)
        with pytest.raises(RequestsOAuthError) as exc_info:
            sess.get("https://resource.test/start")
        assert_untrusted(exc_info)


def test_requests_manual_next_is_checked_for_its_chain():
    def handler(request):
        path = path_of(request.url)
        if path == "/start":
            location = (
                "https://resource.test/next"
                if request.headers.get("X-Scenario") != "evil"
                else "https://evil.test/next"
            )
            return requests_response(
                302, headers={"Location": location}, url=request.url
            )
        return requests_response(200, {"ok": True}, url=request.url)

    with OAuth2Session(
        "foo",
        token=VALID_TOKEN,
        credential_origins={"resource": ["https://resource.test"], "token": []},
    ) as sess:
        mount_fake_adapter(sess, handler)

        response = sess.get("https://resource.test/start", allow_redirects=False)
        assert response.next is not None
        assert response.next.url == "https://resource.test/next"
        follow_up = sess.send(response.next)
        assert follow_up.json() == {"ok": True}

        evil_response = sess.get(
            "https://resource.test/start",
            allow_redirects=False,
            headers={"X-Scenario": "evil"},
        )
        assert evil_response.next.url == "https://evil.test/next"
        with pytest.raises(RequestsOAuthError) as exc_info:
            sess.send(evil_response.next)
        assert_untrusted(exc_info)


@pytest.mark.parametrize("token_placement", ["header", "body", "uri"])
def test_requests_token_placement_does_not_affect_origin_check(token_placement):
    seen = []

    def handler(request):
        seen.append(request)
        if path_of(request.url) == "/start":
            return requests_response(
                302, headers={"Location": "/next"}, url=request.url
            )
        return requests_response(200, {"ok": True}, url=request.url)

    with OAuth2Session(
        "foo",
        token=VALID_TOKEN,
        token_placement=token_placement,
        credential_origins={"resource": ["https://resource.test"], "token": []},
    ) as sess:
        mount_fake_adapter(sess, handler)
        with sess.get("https://resource.test/start", stream=True) as response:
            assert response.status_code == 200
            assert response.json() == {"ok": True}

        first = seen[0]
        if token_placement == "header":
            assert first.headers["Authorization"] == "Bearer a"
        elif token_placement == "body":
            body = first.body or ""
            if isinstance(body, bytes):
                body = body.decode()
            assert "access_token=a" in body
        else:
            assert "access_token=a" in first.url


def test_requests_stream_denied_hop_raises_before_transport():
    def handler(request):
        return requests_response(
            302, headers={"Location": "https://evil.test/next"}, url=request.url
        )

    with OAuth2Session(
        "foo",
        token=VALID_TOKEN,
        credential_origins={"resource": ["https://resource.test"], "token": []},
    ) as sess:
        adapter = mount_fake_adapter(sess, handler)
        with pytest.raises(RequestsOAuthError) as exc_info:
            sess.get("https://resource.test/start", stream=True)
        assert_untrusted(exc_info)
        # Only the first hop was handed to the adapter.
        assert len(adapter.requests) == 1


def test_requests_withhold_token_and_custom_auth_bypass_guard():
    def handler(request):
        return requests_response(200, {"url": request.url}, url=request.url)

    with OAuth2Session(
        "foo", token=VALID_TOKEN, credential_origins=RESOURCE_CONFIG
    ) as sess:
        mount_fake_adapter(sess, handler)

        # Explicitly withholding the token keeps the historical behaviour.
        response = sess.get("https://anything.test/x", withhold_token=True)
        assert response.json()["url"] == "https://anything.test/x"

        # Caller-supplied auth bypasses the managed resource chain.
        class CustomAuth(requests.auth.AuthBase):
            def __call__(self, req):
                req.headers["X-Custom-Auth"] = "yes"
                return req

        response = sess.get("https://anything.test/y", auth=CustomAuth())
        assert response.request.headers["X-Custom-Auth"] == "yes"


def test_requests_none_config_keeps_redirect_behavior():
    def handler(request):
        if path_of(request.url) == "/start":
            return requests_response(
                302,
                headers={"Location": "https://totally-other.example/end"},
                url=request.url,
            )
        return requests_response(200, {"ok": True}, url=request.url)

    with OAuth2Session("foo", token=VALID_TOKEN) as sess:
        mount_fake_adapter(sess, handler)
        response = sess.get("https://resource.test/start")
        assert response.json() == {"ok": True}
        assert response.url == "https://totally-other.example/end"


def test_requests_fetch_token_uses_token_list():
    def handler(request):
        assert path_of(request.url) == "/token"
        return requests_response(200, NEW_TOKEN, url=request.url)

    with OAuth2Session(
        "foo", credential_origins={"resource": [], "token": ["https://token.test"]}
    ) as sess:
        mount_fake_adapter(sess, handler)
        token = sess.fetch_token("https://token.test/token", code="v")
        assert token["access_token"] == "a"

    with OAuth2Session(
        "foo", credential_origins={"resource": [], "token": ["https://token.test"]}
    ) as sess:
        mount_fake_adapter(sess, handler)
        with pytest.raises(RequestsOAuthError) as exc_info:
            sess.fetch_token("https://evil-token.test/token", code="v")
        assert_untrusted(exc_info)


def test_requests_token_redirect_is_pinned_to_first_origin():
    def handler(request):
        if request.url.startswith("https://token-a.test/token"):
            return requests_response(
                302, headers={"Location": "https://token-b.test/token"}, url=request.url
            )
        if request.url.startswith("https://token-b.test/token"):
            return requests_response(200, NEW_TOKEN, url=request.url)
        if request.url.startswith("https://token-a.test/other"):
            return requests_response(200, NEW_TOKEN, url=request.url)
        raise AssertionError(request.url)

    config = {"resource": [], "token": ["https://token-a.test", "https://token-b.test"]}
    with OAuth2Session("foo", credential_origins=config) as sess:
        mount_fake_adapter(sess, handler)

        # The second origin is listed, but a token chain may not leave the
        # origin of its first actually-sent request.
        with pytest.raises(RequestsOAuthError) as exc_info:
            sess.fetch_token("https://token-a.test/token")
        assert_untrusted(exc_info)

        # A same-origin redirect is allowed.
        token = sess.fetch_token("https://token-a.test/other", code="v")
        assert token["access_token"] == "a"


def test_requests_refresh_hook_url_is_checked_after_hook():
    def handler(request):
        if request.url.startswith("https://hook-token.test/token"):
            return requests_response(200, NEW_TOKEN, url=request.url)
        raise AssertionError(request.url)

    config = {
        "resource": [],
        "token": ["https://provider.test", "https://hook-token.test"],
    }
    with OAuth2Session("foo", credential_origins=config) as sess:
        mount_fake_adapter(sess, handler)

        def change_url(url, headers, body):
            return "https://hook-token.test/token", headers, body

        sess.register_compliance_hook("refresh_token_request", change_url)
        token = sess.refresh_token("https://provider.test/token", refresh_token="b")
        assert token["access_token"] == "a"

    with OAuth2Session(
        "foo", credential_origins={"resource": [], "token": ["https://provider.test"]}
    ) as sess:
        mount_fake_adapter(sess, handler)
        sess.register_compliance_hook(
            "refresh_token_request",
            lambda url, headers, body: (
                "https://hook-token.test/token",
                headers,
                body,
            ),
        )
        with pytest.raises(RequestsOAuthError) as exc_info:
            sess.refresh_token("https://provider.test/token", refresh_token="b")
        assert_untrusted(exc_info)


def test_requests_auto_refresh_separates_resource_and_token_lists():
    events = []

    def handler(request):
        events.append(request.url)
        if request.url.startswith("https://provider.test/token"):
            return requests_response(200, NEW_TOKEN, url=request.url)
        if request.url == "https://resource.test/user":
            assert request.headers.get("Authorization") == "Bearer a"
            return requests_response(200, {"ok": True}, url=request.url)
        raise AssertionError(request.url)

    config = {"resource": ["https://resource.test"], "token": ["https://provider.test"]}
    with OAuth2Session(
        "foo",
        token=EXPIRED_TOKEN,
        token_endpoint="https://provider.test/token",
        credential_origins=config,
    ) as sess:
        adapter = mount_fake_adapter(sess, handler)

        response = sess.get("https://resource.test/user")
        assert response.json() == {"ok": True}
        assert events == [
            "https://provider.test/token",
            "https://resource.test/user",
        ]

        # An untrusted first resource address fails before any refresh.
        events.clear()
        adapter.requests.clear()
        with pytest.raises(RequestsOAuthError) as exc_info:
            sess.get("https://evil-resource.test/user")
        assert_untrusted(exc_info)
        assert events == []
        assert adapter.requests == []


# ---------------------------------------------------------------------------
# httpx sync client tests
# ---------------------------------------------------------------------------


def httpx_redirect_handler(request: httpx2.Request) -> httpx2.Response:
    url = str(request.url)
    path = urlsplit(url).path
    if url.startswith("https://resource.test/start"):
        return httpx2.Response(302, headers={"location": "https://resource.test/next"})
    if url == "https://resource.test/next":
        assert request.headers.get("authorization") == "Bearer a"
        return httpx2.Response(200, json={"path": "next"})
    if url == "https://resource.test/cross":
        return httpx2.Response(302, headers={"location": "https://evil.test/next"})
    if url == "https://resource.test/stream":
        return httpx2.Response(302, headers={"location": "https://resource.test/final"})
    if url == "https://resource.test/final":
        return httpx2.Response(200, json={"stream": True})
    if url.startswith("https://token-a.test/token"):
        return httpx2.Response(302, headers={"location": "https://token-b.test/token"})
    if url.startswith("https://token-b.test/token"):
        return httpx2.Response(200, json=NEW_TOKEN)
    if url.startswith("https://provider.test/token"):
        return httpx2.Response(200, json=NEW_TOKEN)
    if url == "https://resource.test/user":
        return httpx2.Response(200, json={"ok": True})
    if url == "https://resource.test/start-manual":
        return httpx2.Response(302, headers={"location": "https://resource.test/next"})
    return httpx2.Response(404, json={"url": url, "path": path})


def test_httpx_sync_resource_redirect_hops():
    config = {"resource": ["https://resource.test"], "token": []}
    transport = httpx2.MockTransport(httpx_redirect_handler)
    with OAuth2Client(
        "foo",
        token=VALID_TOKEN,
        credential_origins=config,
        transport=transport,
        follow_redirects=True,
    ) as client:
        response = client.get("https://resource.test/start")
        assert response.json() == {"path": "next"}

        with pytest.raises(HttpxOAuthError) as exc_info:
            client.get("https://resource.test/cross")
        assert_untrusted(exc_info)

        with pytest.raises(HttpxOAuthError) as exc_info:
            client.get("http://resource.test/start")
        assert_untrusted(exc_info)

        with pytest.raises(HttpxOAuthError) as exc_info:
            client.get("https://user:pass@resource.test/start")
        assert_untrusted(exc_info)


def test_httpx_sync_manual_next_request():
    config = {"resource": ["https://resource.test"], "token": []}
    transport = httpx2.MockTransport(httpx_redirect_handler)
    with OAuth2Client(
        "foo", token=VALID_TOKEN, credential_origins=config, transport=transport
    ) as client:
        response = client.get("https://resource.test/start-manual")
        assert response.status_code == 302
        assert response.next_request is not None
        follow_up = client.send(response.next_request)
        assert follow_up.json() == {"path": "next"}


def test_httpx_sync_stream_checked():
    config = {"resource": ["https://resource.test"], "token": []}
    transport = httpx2.MockTransport(httpx_redirect_handler)
    with OAuth2Client(
        "foo",
        token=VALID_TOKEN,
        credential_origins=config,
        transport=transport,
        follow_redirects=True,
    ) as client:
        with client.stream("GET", "https://resource.test/stream") as response:
            assert response.status_code == 200
            assert response.json() == {"stream": True}


def test_httpx_sync_bypass_guard():
    transport = httpx2.MockTransport(httpx_redirect_handler)
    with OAuth2Client(
        "foo",
        token=VALID_TOKEN,
        credential_origins=RESOURCE_CONFIG,
        transport=transport,
    ) as client:
        response = client.request("GET", "https://anything.test/", withhold_token=True)
        assert response.status_code == 404  # handler's fallback, but sent

        class CustomAuth(httpx2.Auth):
            def auth_flow(self, request):
                request.headers["X-Custom"] = "yes"
                yield request

        response = client.get("https://anything.test/", auth=CustomAuth())
        assert response.request.headers["X-Custom"] == "yes"


def test_httpx_sync_token_pin_and_auto_refresh():
    config = {
        "resource": ["https://resource.test"],
        "token": [
            "https://token-a.test",
            "https://token-b.test",
            "https://provider.test",
        ],
    }
    transport = httpx2.MockTransport(httpx_redirect_handler)
    with OAuth2Client(
        "foo", credential_origins=config, transport=transport, follow_redirects=True
    ) as client:
        with pytest.raises(HttpxOAuthError) as exc_info:
            client.fetch_token("https://token-a.test/token")
        assert_untrusted(exc_info)

    refresh_transport = httpx2.MockTransport(httpx_redirect_handler)
    with OAuth2Client(
        "foo",
        token=EXPIRED_TOKEN,
        token_endpoint="https://provider.test/token",
        credential_origins=config,
        transport=refresh_transport,
    ) as client:
        response = client.get("https://resource.test/user")
        assert response.json() == {"ok": True}

        with pytest.raises(HttpxOAuthError) as exc_info:
            client.get("https://evil-resource.test/user")
        assert_untrusted(exc_info)


# ---------------------------------------------------------------------------
# httpx async client tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_httpx_async_resource_redirect_hops():
    config = {"resource": ["https://resource.test"], "token": []}
    transport = httpx2.MockTransport(httpx_redirect_handler)
    async with AsyncOAuth2Client(
        "foo",
        token=VALID_TOKEN,
        credential_origins=config,
        transport=transport,
        follow_redirects=True,
    ) as client:
        response = await client.get("https://resource.test/start")
        assert response.json() == {"path": "next"}

        with pytest.raises(HttpxOAuthError) as exc_info:
            await client.get("https://resource.test/cross")
        assert_untrusted(exc_info)

        with pytest.raises(HttpxOAuthError) as exc_info:
            await client.get("https://user@resource.test/start")
        assert_untrusted(exc_info)


@pytest.mark.asyncio
async def test_httpx_async_manual_next_request():
    config = {"resource": ["https://resource.test"], "token": []}
    transport = httpx2.MockTransport(httpx_redirect_handler)
    async with AsyncOAuth2Client(
        "foo", token=VALID_TOKEN, credential_origins=config, transport=transport
    ) as client:
        response = await client.get("https://resource.test/start-manual")
        assert response.next_request is not None
        follow_up = await client.send(response.next_request)
        assert follow_up.json() == {"path": "next"}


@pytest.mark.asyncio
async def test_httpx_async_stream_checked():
    config = {"resource": ["https://resource.test"], "token": []}
    transport = httpx2.MockTransport(httpx_redirect_handler)
    async with AsyncOAuth2Client(
        "foo",
        token=VALID_TOKEN,
        credential_origins=config,
        transport=transport,
        follow_redirects=True,
    ) as client:
        async with client.stream("GET", "https://resource.test/stream") as response:
            assert response.status_code == 200
            assert response.json() == {"stream": True}


@pytest.mark.asyncio
async def test_httpx_async_token_pin_and_auto_refresh():
    config = {
        "resource": ["https://resource.test"],
        "token": [
            "https://token-a.test",
            "https://token-b.test",
            "https://provider.test",
        ],
    }
    transport = httpx2.MockTransport(httpx_redirect_handler)
    async with AsyncOAuth2Client(
        "foo", credential_origins=config, transport=transport, follow_redirects=True
    ) as client:
        with pytest.raises(HttpxOAuthError) as exc_info:
            await client.fetch_token("https://token-a.test/token")
        assert_untrusted(exc_info)

    refresh_transport = httpx2.MockTransport(httpx_redirect_handler)
    async with AsyncOAuth2Client(
        "foo",
        token=EXPIRED_TOKEN,
        token_endpoint="https://provider.test/token",
        credential_origins=config,
        transport=refresh_transport,
    ) as client:
        response = await client.get("https://resource.test/user")
        assert response.json() == {"ok": True}

        with pytest.raises(HttpxOAuthError) as exc_info:
            await client.get("https://evil-resource.test/user")
        assert_untrusted(exc_info)


@pytest.mark.asyncio
async def test_httpx_async_interleaved_chains_keep_their_own_checks():
    def handler(request: httpx2.Request) -> httpx2.Response:
        url = str(request.url)
        routes = {
            "https://a.test/start": ("https://a.test/hop", 302),
            "https://b.test/start": ("https://b.test/hop", 302),
            "https://a.test/hop": (None, 200),
            "https://b.test/hop": (None, 200),
        }
        if url in routes:
            location, status = routes[url]
            if status == 302:
                return httpx2.Response(302, headers={"location": location})
            return httpx2.Response(
                200, json={"chain": url.split("//")[1].split(".")[0]}
            )
        return httpx2.Response(404)

    config = {"resource": ["https://a.test", "https://b.test"], "token": []}
    transport = httpx2.MockTransport(handler)
    async with AsyncOAuth2Client(
        "foo", token=VALID_TOKEN, credential_origins=config, transport=transport
    ) as client:
        first_a = await client.get("https://a.test/start")
        first_b = await client.get("https://b.test/start")

        # Drive the two produced next_requests concurrently; each must use
        # the chain stamped on its own request.
        response_a, response_b = await asyncio.gather(
            client.send(first_a.next_request),
            client.send(first_b.next_request),
        )
        assert response_a.json() == {"chain": "a"}
        assert response_b.json() == {"chain": "b"}

        results = await asyncio.gather(
            client.get("https://a.test/hop"),
            client.get("https://b.test/hop"),
        )
        assert [item.json()["chain"] for item in results] == ["a", "b"]
