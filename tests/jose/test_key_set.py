import pytest

from authlib.jose import ECKey
from authlib.jose import KeySelectionError
from authlib.jose import KeySet
from authlib.jose import OctKey
from authlib.jose import RSAKey
from tests.util import read_file_path


def _oct(kid, **options):
    return OctKey.import_key(f"secret-{kid}", {"kid": kid, **options})


def test_replace_validates_and_copies():
    key1 = _oct("k1")
    key2 = _oct("k2")
    source = [key1]

    key_set = KeySet(source)
    assert key_set.generation == 0
    assert key_set.keys == (key1,)

    new_generation = key_set.replace([key1, key2])
    assert new_generation == 1
    assert key_set.generation == 1
    assert isinstance(key_set.keys, tuple)
    assert key_set.keys == (key1, key2)

    # mutating the source iterable never affects the stored set
    source.append(key2)
    assert key_set.keys == (key1, key2)


def test_replace_failure_keeps_old_set():
    key1 = _oct("k1")
    key_set = KeySet([key1])

    with pytest.raises(KeySelectionError):
        key_set.replace([key1, "not-a-key"])
    assert key_set.keys == (key1,)
    assert key_set.generation == 0

    with pytest.raises(KeySelectionError):
        key_set.replace("not-an-iterable")
    assert key_set.keys == (key1,)
    assert key_set.generation == 0

    with pytest.raises(KeySelectionError):
        key_set.replace(None)
    assert key_set.keys == (key1,)
    assert key_set.generation == 0


def test_snapshot_is_generation_pinned_and_frozen():
    key1 = _oct("k1", use="sig", alg="HS256")
    key2 = _oct("k2", use="sig", alg="HS256")
    key_set = KeySet([key1, key2])

    snapshot = key_set._snapshot()
    assert snapshot.generation == key_set.generation
    assert snapshot.keys == key_set.keys

    key_set.replace([key1])
    assert key_set.generation == 1
    # the snapshot keeps the old generation view
    assert snapshot.generation == 0
    assert len(snapshot.keys) == 2

    with pytest.raises(KeySelectionError):
        snapshot.replace([key1])


def test_resolve_requires_valid_operation_and_alg():
    key_set = KeySet([_oct("k1", alg="HS256")])

    with pytest.raises(KeySelectionError):
        key_set.resolve({"alg": "HS256", "kid": "k1"}, "wrapKey")

    with pytest.raises(KeySelectionError):
        key_set.resolve({"kid": "k1"}, "verify")


def test_resolve_by_kid():
    key1 = _oct("k1", use="sig", alg="HS256")
    key2 = _oct("k2", use="sig", alg="HS256")
    key_set = KeySet([key1, key2])

    assert key_set.resolve({"alg": "HS256", "kid": "k1"}, "verify") is key1
    assert key_set.resolve({"alg": "HS256", "kid": "k2"}, "sign") is key2

    with pytest.raises(KeySelectionError) as exc:
        key_set.resolve({"alg": "HS256", "kid": "missing"}, "verify")
    assert exc.value.reason == KeySelectionError.NOT_FOUND


def test_resolve_without_kid_needs_unique_candidate():
    key1 = _oct("k1", use="sig", alg="HS256")
    key_set = KeySet([key1])

    assert key_set.resolve({"alg": "HS256"}, "verify") is key1

    key2 = _oct("k2", use="sig", alg="HS256")
    multi = KeySet([key1, key2])
    with pytest.raises(KeySelectionError) as exc:
        multi.resolve({"alg": "HS256"}, "verify")
    assert exc.value.reason == KeySelectionError.MULTIPLE

    with pytest.raises(KeySelectionError) as exc:
        KeySet([]).resolve({"alg": "HS256"}, "verify")
    assert exc.value.reason == KeySelectionError.NOT_FOUND


def test_resolve_checks_use():
    sig_key = _oct("s1", use="sig", alg="HS256")
    enc_key = OctKey.import_key("0123456789abcdef", {"kid": "e1", "use": "enc"})
    key_set = KeySet([sig_key, enc_key])

    with pytest.raises(KeySelectionError) as exc:
        key_set.resolve({"alg": "HS256", "kid": "e1"}, "verify")
    assert exc.value.reason == KeySelectionError.USE_CONFLICT

    with pytest.raises(KeySelectionError) as exc:
        key_set.resolve({"alg": "HS256", "kid": "s1"}, "encrypt")
    assert exc.value.reason == KeySelectionError.USE_CONFLICT

    # a key without "use" is still acceptable for verify
    plain = _oct("p1")
    assert KeySet([plain]).resolve({"alg": "HS256", "kid": "p1"}, "verify") is plain


def test_resolve_checks_key_ops():
    key = OctKey.import_key("secret-ko", {"kid": "ko", "key_ops": ["sign"]})
    key_set = KeySet([key])

    with pytest.raises(KeySelectionError) as exc:
        key_set.resolve({"alg": "HS256", "kid": "ko"}, "verify")
    assert exc.value.reason == KeySelectionError.KEY_OPS_CONFLICT

    assert key_set.resolve({"alg": "HS256", "kid": "ko"}, "sign") is key


def test_resolve_checks_alg():
    key = _oct("a1", alg="HS256")
    key_set = KeySet([key])

    with pytest.raises(KeySelectionError) as exc:
        key_set.resolve({"alg": "HS384", "kid": "a1"}, "verify")
    assert exc.value.reason == KeySelectionError.ALG_CONFLICT


def test_resolve_checks_key_type_and_curve():
    oct_key = _oct("o1", use="sig")
    with pytest.raises(KeySelectionError) as exc:
        KeySet([oct_key]).resolve({"alg": "RS256", "kid": "o1"}, "verify")
    assert exc.value.reason == KeySelectionError.KTY_CONFLICT

    ec_key = ECKey.generate_key("P-256", {"kid": "ec1"})
    with pytest.raises(KeySelectionError) as exc:
        KeySet([ec_key]).resolve({"alg": "ES512", "kid": "ec1"}, "verify")
    assert exc.value.reason == KeySelectionError.KTY_CONFLICT
    assert KeySet([ec_key]).resolve({"alg": "ES256", "kid": "ec1"}, "verify") is ec_key


def test_resolve_requires_private_material_for_private_ops():
    private_pem = read_file_path("rsa_private.pem")
    public_pem = read_file_path("rsa_public.pem")
    rsa_private = RSAKey.import_key(private_pem, {"kid": "rsa1", "use": "sig"})
    rsa_public = RSAKey.import_key(public_pem, {"kid": "rsa1", "use": "sig"})

    assert (
        KeySet([rsa_public]).resolve({"alg": "RS256", "kid": "rsa1"}, "verify")
        is rsa_public
    )
    with pytest.raises(KeySelectionError):
        KeySet([rsa_public]).resolve({"alg": "RS256", "kid": "rsa1"}, "sign")
    assert (
        KeySet([rsa_private]).resolve({"alg": "RS256", "kid": "rsa1"}, "sign")
        is rsa_private
    )


def test_resolve_duplicate_kid():
    sig_key = _oct("dup", use="sig", alg="HS256")
    enc_key = OctKey.import_key("0123456789abcdef", {"kid": "dup", "use": "enc"})
    key_set = KeySet([sig_key, enc_key])

    # only one of the duplicated kids fits the request
    assert key_set.resolve({"alg": "HS256", "kid": "dup"}, "verify") is sig_key

    # nothing fits -> ambiguous, no fallback to the first entry
    with pytest.raises(KeySelectionError) as exc:
        key_set.resolve({"alg": "RS256", "kid": "dup"}, "encrypt")
    assert exc.value.reason == KeySelectionError.AMBIGUOUS_KID

    # two keys with the same kid both fitting -> ambiguous
    twin1 = _oct("twin", use="sig", alg="HS256")
    twin2 = OctKey.import_key(
        "other-secret", {"kid": "twin", "use": "sig", "alg": "HS256"}
    )
    with pytest.raises(KeySelectionError) as exc:
        KeySet([twin1, twin2]).resolve({"alg": "HS256", "kid": "twin"}, "verify")
    assert exc.value.reason == KeySelectionError.AMBIGUOUS_KID
