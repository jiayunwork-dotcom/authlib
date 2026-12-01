import pytest

from authlib.jose import CriticalHeaderError
from authlib.jose import CriticalHeaderPolicy
from authlib.jose import CriticalHeaderPolicyView
from authlib.jose import JsonWebEncryption
from authlib.jose import JsonWebSignature
from authlib.jose import JsonWebToken
from authlib.jose import KeySelectionError
from authlib.jose import OKPKey
from authlib.jose import errors


def accept(header):
    return True


def reject(header):
    return False


# ---------------------------------------------------------------------------
# CriticalHeaderPolicy itself
# ---------------------------------------------------------------------------


def test_policy_initial_generation_is_zero():
    policy = CriticalHeaderPolicy()
    assert policy.generation == 0
    view = policy.view()
    assert isinstance(view, CriticalHeaderPolicyView)
    assert view.generation == 0
    assert dict(view.checkers) == {}


def test_policy_register_validates_arguments_and_stays_unchanged_on_failure():
    policy = CriticalHeaderPolicy()

    with pytest.raises(KeySelectionError):
        policy.register("", accept)
    with pytest.raises(KeySelectionError):
        policy.register(42, accept)
    with pytest.raises(KeySelectionError):
        policy.register("http://example.com/ext", "not callable")
    assert policy.generation == 0
    assert dict(policy.view().checkers) == {}

    policy.register("http://example.com/ext", accept)
    assert policy.generation == 1

    # duplicate registration is rejected and does not bump the generation
    with pytest.raises(KeySelectionError):
        policy.register("http://example.com/ext", accept)
    assert policy.generation == 1
    assert policy.view().checkers["http://example.com/ext"] is accept

    # non-callable checker for a fresh name also fails atomically
    with pytest.raises(KeySelectionError):
        policy.register("http://example.com/other", None)
    assert policy.generation == 1
    assert "http://example.com/other" not in policy.view().checkers


def test_policy_view_is_immutable_and_pinned_to_a_generation():
    policy = CriticalHeaderPolicy()
    view = policy.view()
    policy.register("ext", accept)

    # the old view must not see the later registration
    assert view.generation == 0
    assert "ext" not in view.checkers
    assert policy.view().generation == 1
    assert "ext" in policy.view().checkers

    with pytest.raises(TypeError):
        view.checkers["ext"] = accept


def test_view_check_without_crit_passes_through():
    view = CriticalHeaderPolicy().view()
    view.check({"alg": "HS256"})
    view.check({})


@pytest.mark.parametrize(
    "crit",
    [
        [],
        "not-a-list",
        ["ok", 3],
        ["a", "a"],
        [""],
    ],
)
def test_view_check_rejects_malformed_crit(crit):
    policy = CriticalHeaderPolicy()
    policy.register("ok", accept)
    with pytest.raises(CriticalHeaderError):
        policy.view().check({"alg": "HS256", "crit": crit, "ok": True})


def test_view_check_requires_name_in_header_registration_and_truthy_checker():
    policy = CriticalHeaderPolicy()
    policy.register("present", accept)
    policy.register("denied", reject)
    view = policy.view()

    # name listed in crit but absent from the header
    with pytest.raises(CriticalHeaderError):
        view.check({"alg": "HS256", "crit": ["present"]})

    # name present in header but not registered
    with pytest.raises(CriticalHeaderError):
        view.check({"alg": "HS256", "crit": ["unknown"], "unknown": 1})

    # registered checker returns a falsey value
    with pytest.raises(CriticalHeaderError):
        view.check({"alg": "HS256", "crit": ["denied"], "denied": "x"})

    # truthy checker with the name present in the same header succeeds
    view.check({"alg": "HS256", "crit": ["present"], "present": 1})


def test_view_check_passes_complete_header_to_checker():
    seen = []

    def checker(header):
        seen.append(dict(header))
        return header.get("ext") == "expected"

    policy = CriticalHeaderPolicy()
    policy.register("ext", checker)
    policy.view().check({"alg": "HS256", "crit": ["ext"], "ext": "expected"})
    assert seen == [{"alg": "HS256", "crit": ["ext"], "ext": "expected"}]


# ---------------------------------------------------------------------------
# JWS compact
# ---------------------------------------------------------------------------


def _jws_policy():
    policy = CriticalHeaderPolicy()
    policy.register("ext", lambda header: header.get("ext") == "ok")
    return policy


def test_jws_compact_without_critical_keeps_legacy_behavior():
    jws = JsonWebSignature()
    # crit listing a name absent from the header historically raises the
    # InvalidCritHeaderParameterNameError, not CriticalHeaderError
    token = (
        "eyJhbGciOiJIUzI1NiIsImNyaXQiOlsia2lkIl19."
        "aGVsbG8.RVimhJH2LRGAeHy0ZcbR9xsgKhzhxIBkHs7S_TDgWvc"
    )
    with pytest.raises(errors.InvalidCritHeaderParameterNameError):
        jws.deserialize_compact(token, "secret")

    # a token without crit behaves exactly as before
    s = jws.serialize_compact({"alg": "HS256"}, b"hello", "secret")
    data = jws.deserialize_compact(s, "secret")
    assert data["payload"] == b"hello"


def test_jws_compact_accepts_understood_crit_and_rejects_otherwise():
    jws = JsonWebSignature()
    policy = _jws_policy()
    # a permissive policy is used to mint tokens the strict policy rejects
    lenient = CriticalHeaderPolicy()
    lenient.register("ext", accept)
    lenient.register("other", accept)

    good = jws.serialize_compact(
        {"alg": "HS256", "crit": ["ext"], "ext": "ok"},
        b"hello",
        "secret",
        critical=policy,
    )
    data = jws.deserialize_compact(good, "secret", critical=policy)
    assert data["payload"] == b"hello"

    # crit name present but checker denies the header value
    bad_value = jws.serialize_compact(
        {"alg": "HS256", "crit": ["ext"], "ext": "nope"},
        b"hello",
        "secret",
        critical=lenient,
    )
    with pytest.raises(CriticalHeaderError):
        jws.deserialize_compact(bad_value, "secret", critical=policy)

    # unregistered crit name
    unregistered = jws.serialize_compact(
        {"alg": "HS256", "crit": ["other"], "other": 1},
        b"hello",
        "secret",
        critical=lenient,
    )
    with pytest.raises(CriticalHeaderError):
        jws.deserialize_compact(unregistered, "secret", critical=policy)

    # malformed crit is a CriticalHeaderError once a policy is supplied;
    # mint it through the legacy path, which does not check duplicates and
    # accepts the registered "kid" name
    legacy_jws = JsonWebSignature()
    malformed = legacy_jws.serialize_compact(
        {"alg": "HS256", "crit": ["kid", "kid"], "kid": "k"},
        b"hello",
        "secret",
    )
    with pytest.raises(CriticalHeaderError):
        jws.deserialize_compact(malformed, "secret", critical=policy)


def test_jws_compact_serialize_enforces_policy_before_signing():
    jws = JsonWebSignature()
    policy = CriticalHeaderPolicy()  # nothing registered

    with pytest.raises(CriticalHeaderError):
        jws.serialize_compact(
            {"alg": "HS256", "crit": ["ext"], "ext": "ok"},
            b"hello",
            "secret",
            critical=policy,
        )

    # policy=None preserves the legacy serialize behavior
    jws.serialize_compact(
        {"alg": "HS256", "crit": ["kid"], "kid": "1"},
        b"hello",
        "secret",
    )


# ---------------------------------------------------------------------------
# JWS JSON (flattened and general)
# ---------------------------------------------------------------------------


def test_jws_json_flattened_uses_policy_on_merged_header():
    jws = JsonWebSignature()
    policy = CriticalHeaderPolicy()
    policy.register("ext", lambda header: header.get("ext") == "ok")

    header = {
        "protected": {"alg": "HS256", "crit": ["ext"]},
        "header": {"ext": "ok"},
    }
    obj = jws.serialize_json(header, b"hello", "secret", critical=policy)
    data = jws.deserialize_json(obj, "secret", critical=policy)
    assert data["payload"] == b"hello"

    # same object rejected when the checker would deny it
    obj["header"] = {"ext": "nope"}
    with pytest.raises(CriticalHeaderError):
        jws.deserialize_json(obj, "secret", critical=policy)


def test_jws_json_general_uses_one_view_for_all_signatures():
    jws = JsonWebSignature(algorithms=["HS256"])
    policy = CriticalHeaderPolicy()
    policy.register("ext", accept)

    headers = [
        {
            "protected": {"alg": "HS256", "crit": ["ext"]},
            "header": {"ext": "a"},
        },
        {
            "protected": {"alg": "HS256", "crit": ["ext"]},
            "header": {"ext": "b"},
        },
    ]
    obj = jws.serialize_json(headers, b"hello", "secret", critical=policy)
    data = jws.deserialize_json(obj, "secret", critical=policy)
    assert data["payload"] == b"hello"


def test_registration_mid_parse_cannot_mix_generations():
    # The first signature's checker registers a brand new extension as a
    # side effect. The view used by the parse was captured before that
    # registration, so the second signature listing the new name in "crit"
    # must still be rejected.
    jws = JsonWebSignature(algorithms=["HS256"])
    policy = CriticalHeaderPolicy()

    def register_late(header):
        try:
            policy.register("late", accept)
        except KeySelectionError:
            # already registered by an earlier signature
            pass
        return True

    policy.register("trigger", register_late)

    # mint the object with a policy that already understands both names
    minting = CriticalHeaderPolicy()
    minting.register("trigger", accept)
    minting.register("late", accept)

    headers = [
        {
            "protected": {"alg": "HS256", "crit": ["trigger"]},
            "header": {"trigger": 1},
        },
        {
            "protected": {"alg": "HS256", "crit": ["late"]},
            "header": {"late": 1},
        },
    ]
    obj = jws.serialize_json(headers, b"hello", "secret", critical=minting)
    with pytest.raises(CriticalHeaderError):
        jws.deserialize_json(obj, "secret", critical=policy)

    # the side-effect registration did land on the live policy, but only the
    # next parse (with a fresh view) can observe it
    assert policy.generation == 2
    fresh = jws.deserialize_json(obj, "secret", critical=policy)
    assert fresh["payload"] == b"hello"


def test_jws_json_generation_stable_within_single_parse():
    jws = JsonWebSignature(algorithms=["HS256"])
    policy = CriticalHeaderPolicy()
    policy.register("ext", accept)
    gen_before = policy.generation

    headers = [
        {
            "protected": {"alg": "HS256", "crit": ["ext"]},
            "header": {"ext": str(i)},
        }
        for i in range(3)
    ]
    obj = jws.serialize_json(headers, b"hello", "secret", critical=policy)
    jws.deserialize_json(obj, "secret", critical=policy)
    assert policy.generation == gen_before


# ---------------------------------------------------------------------------
# JWE compact and JSON
# ---------------------------------------------------------------------------


def test_jwe_compact_critical_roundtrip():
    jwe = JsonWebEncryption()
    key = OKPKey.generate_key("X25519", is_private=True)
    policy = CriticalHeaderPolicy()
    policy.register("ext", lambda header: header.get("ext") == "ok")

    protected = {
        "alg": "ECDH-ES+A128KW",
        "enc": "A128GCM",
        "crit": ["ext"],
        "ext": "ok",
    }
    token = jwe.serialize_compact(protected, b"hello", key, critical=policy)
    rv = jwe.deserialize_compact(token, key, critical=policy)
    assert rv["payload"] == b"hello"

    # without the policy, crit is ignored (legacy behavior)
    legacy = jwe.deserialize_compact(token, key)
    assert legacy["payload"] == b"hello"

    # unknown crit name is rejected when the policy is supplied
    other = dict(protected)
    other["crit"] = ["unknown"]
    other["unknown"] = 1
    token_unknown = jwe.serialize_compact(other, b"hello", key)
    with pytest.raises(CriticalHeaderError):
        jwe.deserialize_compact(token_unknown, key, critical=policy)

    # serialize with the policy also rejects unknown names up-front
    with pytest.raises(CriticalHeaderError):
        jwe.serialize_compact(dict(other), b"hello", key, critical=policy)


def test_jwe_json_multi_recipient_shares_one_generation():
    jwe = JsonWebEncryption()
    key = OKPKey.generate_key("X25519", is_private=True)
    policy = CriticalHeaderPolicy()
    policy.register("ext", accept)

    header_obj = {
        "protected": {
            "alg": "ECDH-ES+A128KW",
            "enc": "A128GCM",
            "crit": ["ext"],
        },
        "unprotected": {"ext": "shared"},
        "recipients": [{"header": {}}, {"header": {"kid": "second"}}],
    }
    obj = jwe.serialize_json(header_obj, b"hello", [key, key], critical=policy)
    rv = jwe.deserialize_json(obj, key, critical=policy)
    assert rv["payload"] == b"hello"

    # policy missing the extension rejects the whole JWE at parse time
    empty_policy = CriticalHeaderPolicy()
    with pytest.raises(CriticalHeaderError):
        jwe.deserialize_json(obj, key, critical=empty_policy)


def test_jwe_json_recipient_header_extension_is_checked():
    jwe = JsonWebEncryption()
    key = OKPKey.generate_key("X25519", is_private=True)
    policy = CriticalHeaderPolicy()
    policy.register("ext", lambda header: header.get("ext") == "ok")

    header_obj = {
        "protected": {
            "alg": "ECDH-ES+A128KW",
            "enc": "A128GCM",
            "crit": ["ext"],
        },
        "recipients": [{"header": {"ext": "ok"}}],
    }
    obj = jwe.serialize_json(header_obj, b"hello", key, critical=policy)
    rv = jwe.deserialize_json(obj, key, critical=policy)
    assert rv["payload"] == b"hello"

    bad = {
        "protected": {
            "alg": "ECDH-ES+A128KW",
            "enc": "A128GCM",
            "crit": ["ext"],
        },
        "recipients": [{"header": {"ext": "nope"}}],
    }
    with pytest.raises(CriticalHeaderError):
        jwe.serialize_json(bad, b"hello", key, critical=policy)


# ---------------------------------------------------------------------------
# JWT
# ---------------------------------------------------------------------------


def test_jwt_decode_applies_policy_to_signed_and_encrypted_tokens():
    token = JsonWebToken(["HS256", "RSA-OAEP", "A128GCM"])
    policy = CriticalHeaderPolicy()
    policy.register("ext", lambda header: header.get("ext") == "ok")

    # JsonWebToken.encode has no critical parameter, so the signed token is
    # produced through the underlying JWS object with the same policy
    jws = JsonWebSignature(["HS256"])
    signed = jws.serialize_compact(
        {"alg": "HS256", "typ": "JWT", "crit": ["ext"], "ext": "ok"},
        b'{"sub":"alice"}',
        "secret",
        critical=policy,
    )
    claims = token.decode(signed, "secret", critical=policy)
    assert claims["sub"] == "alice"

    # a token without crit behaves identically with and without the policy
    plain = jws.serialize_compact(
        {"alg": "HS256", "typ": "JWT"},
        b'{"sub":"alice"}',
        "secret",
    )
    assert token.decode(plain, "secret")["sub"] == "alice"
    assert token.decode(plain, "secret", critical=policy)["sub"] == "alice"

    # a value the strict checker denies can still be minted with a lenient
    # policy; decoding it under the strict policy must then fail
    lenient = CriticalHeaderPolicy()
    lenient.register("ext", accept)
    bad = jws.serialize_compact(
        {"alg": "HS256", "typ": "JWT", "crit": ["ext"], "ext": "nope"},
        b'{"sub":"alice"}',
        "secret",
        critical=lenient,
    )
    with pytest.raises(CriticalHeaderError):
        token.decode(bad, "secret", critical=policy)


def test_jwt_decode_encrypted_token_applies_policy():
    from tests.util import read_file_path

    token = JsonWebToken(["RSA-OAEP", "A256GCM"])
    public_key = read_file_path("rsa_public.pem")
    private_key = read_file_path("rsa_private.pem")
    policy = CriticalHeaderPolicy()
    policy.register("ext", lambda header: header.get("ext") == "ok")

    encrypted = token.encode(
        {
            "alg": "RSA-OAEP",
            "enc": "A256GCM",
            "crit": ["ext"],
            "ext": "ok",
        },
        {"sub": "alice"},
        public_key,
    )
    claims = token.decode(encrypted, private_key, critical=policy)
    assert claims["sub"] == "alice"

    with pytest.raises(CriticalHeaderError):
        token.decode(encrypted, private_key, critical=CriticalHeaderPolicy())


# ---------------------------------------------------------------------------
# Consistency across entry points
# ---------------------------------------------------------------------------


def test_all_entry_points_agree_on_the_same_header():
    jws = JsonWebSignature()
    jwt = JsonWebToken(["HS256"])
    policy = CriticalHeaderPolicy()
    policy.register("ext", reject)
    lenient = CriticalHeaderPolicy()
    lenient.register("ext", accept)
    header = {"alg": "HS256", "crit": ["ext"], "ext": "ok"}

    # every JWS/JWT entry rejects this header for the same reason
    compact = jws.serialize_compact(header, b"hello", "secret", critical=lenient)
    with pytest.raises(CriticalHeaderError):
        jws.deserialize_compact(compact, "secret", critical=policy)
    with pytest.raises(CriticalHeaderError):
        jws.deserialize(compact, "secret", critical=policy)

    flat = jws.serialize_json(
        {"protected": dict(header)},
        b"hello",
        "secret",
        critical=lenient,
    )
    with pytest.raises(CriticalHeaderError):
        jws.deserialize_json(flat, "secret", critical=policy)

    signed = jws.serialize_compact(
        dict(header, typ="JWT"),
        b'{"sub":"x"}',
        "secret",
        critical=lenient,
    )
    with pytest.raises(CriticalHeaderError):
        jwt.decode(signed, "secret", critical=policy)

    # and accept once the checker agrees
    good_policy = CriticalHeaderPolicy()
    good_policy.register("ext", accept)
    assert (
        jws.deserialize_compact(compact, "secret", critical=good_policy)["payload"]
        == b"hello"
    )
    assert (
        jws.deserialize_json(flat, "secret", critical=good_policy)["payload"]
        == b"hello"
    )
    assert jwt.decode(signed, "secret", critical=good_policy)["sub"] == "x"


def test_invalid_critical_argument_type():
    jws = JsonWebSignature()
    s = jws.serialize_compact({"alg": "HS256"}, b"hello", "secret")
    with pytest.raises(TypeError):
        jws.deserialize_compact(s, "secret", critical=object())
