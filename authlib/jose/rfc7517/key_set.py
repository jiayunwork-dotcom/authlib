from authlib.common.encoding import json_dumps

from ..errors import KeySelectionError
from .base_key import Key

#: Operations supported by :meth:`KeySet.resolve`, mapped to the ``use``
#: member declared by RFC 7517 and the private side of the operation.
_OPERATION_USE = {
    "verify": "sig",
    "sign": "sig",
    "decrypt": "enc",
    "encrypt": "enc",
}

_PRIVATE_OPERATIONS = frozenset(["sign", "decrypt"])


class KeySet:
    """This class represents a JSON Web Key Set.

    The set is immutable from the outside: keys are stored as a tuple and
    :meth:`replace` is the only way to exchange the whole set. Every
    successful :meth:`replace` increments :attr:`generation`, which allows
    long running operations to keep working on a single generation view of
    the set via :meth:`_snapshot`.
    """

    def __init__(self, keys):
        self._keys, self.generation = _validate_keys(keys), 0

    @property
    def keys(self):
        return self._keys

    def as_dict(self, is_private=False, **params):
        """Represent this key as a dict of the JSON Web Key Set."""
        return {"keys": [k.as_dict(is_private, **params) for k in self._keys]}

    def as_json(self, is_private=False, **params):
        """Represent this key set as a JSON string."""
        obj = self.as_dict(is_private, **params)
        return json_dumps(obj)

    def replace(self, keys):
        """Replace all keys of the key set.

        The given sequence is fully validated and copied first. Only when
        every element is a :class:`~authlib.jose.rfc7517.base_key.Key` the
        stored sequence is swapped atomically and :attr:`generation` is
        incremented. On failure a :class:`KeySelectionError` is raised and
        the previous key set is left untouched.

        :param keys: an iterable of :class:`Key` instances
        :return: the new generation value
        """
        new_keys, new_generation = _validate_keys(keys), self.generation + 1
        # the two attribute assignments below leave the set in a consistent
        # state: validation above never mutates the current attributes
        self._keys = new_keys
        self.generation = new_generation
        return new_generation

    def resolve(self, header, operation):
        """Resolve exactly one key of the set for the given JOSE header.

        :param header: a mapping containing at least the ``alg`` member and
            optionally a ``kid`` member
        :param operation: one of ``verify``, ``sign``, ``decrypt`` and
            ``encrypt``
        :return: the single matching :class:`Key`
        :raise: :class:`KeySelectionError` when no key, several keys or only
            conflicting keys match the request
        """
        return _select_key(self, header, operation)

    def _snapshot(self):
        """Return an immutable view of the current generation.

        The returned :class:`KeySet` keeps referencing the same key tuple and
        generation even if the originating set is rotated with
        :meth:`replace`. JOSE multi-recipient / multi-signature operations
        use it to make sure that every key resolution of one call shares the
        same generation.
        """
        return _KeySetView(self._keys, self.generation)

    def find_by_kid(self, kid, **params):
        """Find the key matches the given kid value.

        :param kid: A string of kid
        :return: Key instance
        :raise: ValueError
        """
        # Proposed fix, feel free to do something else but the idea is that we take the only key
        # of the set if no kid is specified
        if kid is None and len(self._keys) == 1:
            return self._keys[0]

        keys = [key for key in self._keys if key.kid == kid]
        if params:
            keys = list(_filter_keys_by_params(keys, **params))

        if keys:
            return keys[0]
        raise ValueError("Key not found")


class _KeySetView(KeySet):
    """A frozen, generation-pinned view of a :class:`KeySet`."""

    def __init__(self, keys, generation):
        # bypass validation: the source KeySet already holds validated keys
        self._keys = tuple(keys)
        self.generation = generation

    def replace(self, keys):
        raise KeySelectionError(
            description="A generation snapshot of a KeySet cannot be rotated",
        )

    def _snapshot(self):
        return self


def _validate_keys(keys):
    """Validate and copy a key sequence, without touching any state."""
    if isinstance(keys, (str, bytes)) or not hasattr(keys, "__iter__"):
        raise KeySelectionError(
            description="KeySet requires an iterable of Key instances",
        )

    copied = tuple(keys)
    for key in copied:
        if not isinstance(key, Key):
            raise KeySelectionError(
                description="KeySet can only contain Key instances",
            )
    return copied


def _select_key(key_set, header, operation):
    if operation not in _OPERATION_USE:
        raise KeySelectionError(
            description=(
                f'Unsupported key operation "{operation}"; expected one of '
                "verify, sign, decrypt, encrypt"
            ),
            operation=operation,
            header=header,
        )

    if not isinstance(header, dict) or "alg" not in header:
        raise KeySelectionError(
            description='Header must contain an "alg" value',
            operation=operation,
            header=header,
        )

    alg = header["alg"]
    kid = header.get("kid")
    expected_use = _OPERATION_USE[operation]

    if kid is not None:
        candidates = [key for key in key_set.keys if key.kid == kid]
        if not candidates:
            raise KeySelectionError(
                description=f'No key found for kid "{kid}"',
                reason=KeySelectionError.NOT_FOUND,
                operation=operation,
                header=header,
            )
        # a duplicated kid is only acceptable when every key with that kid
        # matches the request; otherwise the selection would be ambiguous
        if len(candidates) > 1:
            matching = [
                key for key in candidates if _matches(key, alg, operation, expected_use)
            ]
            if len(matching) != 1:
                raise KeySelectionError(
                    description=f'Ambiguous key set: kid "{kid}" is not unique',
                    reason=KeySelectionError.AMBIGUOUS_KID,
                    operation=operation,
                    header=header,
                )
            return matching[0]

        key = candidates[0]
        _ensure_match(key, alg, operation, expected_use, header)
        return key

    matching = [
        key for key in key_set.keys if _matches(key, alg, operation, expected_use)
    ]
    if not matching:
        raise KeySelectionError(
            description="No key matches the given header and operation",
            reason=KeySelectionError.NOT_FOUND,
            operation=operation,
            header=header,
        )
    if len(matching) > 1:
        raise KeySelectionError(
            description="Multiple keys match the given header and operation",
            reason=KeySelectionError.MULTIPLE,
            operation=operation,
            header=header,
        )
    return matching[0]


def _matches(key, alg, operation, expected_use):
    """Return True when the key fits the operation, never raising."""
    try:
        _check_use(key, expected_use)
        _check_key_ops(key, operation)
        _check_alg(key, alg)
        _check_kty(key, alg)
        _check_private_side(key, operation)
    except KeySelectionError:
        return False
    return True


def _ensure_match(key, alg, operation, expected_use, header):
    _check_use(key, expected_use)
    _check_key_ops(key, operation)
    _check_alg(key, alg)
    _check_kty(key, alg)
    _check_private_side(key, operation)


def _check_use(key, expected_use):
    use = key.tokens.get("use")
    if use is not None and use != expected_use:
        raise KeySelectionError(
            description=f'Key use "{use}" does not fit the requested operation',
            reason=KeySelectionError.USE_CONFLICT,
        )


def _check_key_ops(key, operation):
    key_ops = key.tokens.get("key_ops")
    if key_ops is not None and operation not in key_ops:
        raise KeySelectionError(
            description=(f'Key does not declare the "{operation}" key operation'),
            reason=KeySelectionError.KEY_OPS_CONFLICT,
        )


def _check_alg(key, alg):
    designed_alg = key.tokens.get("alg")
    if designed_alg is not None and designed_alg != alg:
        raise KeySelectionError(
            description=(
                f'Key is bound to alg "{designed_alg}", header asks for "{alg}"'
            ),
            reason=KeySelectionError.ALG_CONFLICT,
        )


def _check_private_side(key, operation):
    if operation in _PRIVATE_OPERATIONS and key.public_only:
        raise KeySelectionError(
            description="A private key is required for this operation",
            reason=KeySelectionError.KEY_OPS_CONFLICT,
        )


def _check_kty(key, alg):
    """Check that the algorithm accepts the key type (and curve)."""
    algorithm = _find_algorithm(alg)
    if algorithm is None:
        # unknown algorithms cannot be validated against a key type; the
        # algorithm layer itself rejects unsupported algs before signing
        return
    try:
        algorithm.prepare_key(key)
    except Exception as exc:  # noqa: BLE001 - any rejection means a mismatch
        raise KeySelectionError(
            description=(
                f'Key type "{key.kty}" is not supported by alg "{alg}": {exc}'
            ),
            reason=KeySelectionError.KTY_CONFLICT,
        ) from exc


def _find_algorithm(alg):
    # local imports to keep rfc7517 independent of the JWS/JWE registries
    try:
        from authlib.jose.rfc7515.jws import JsonWebSignature
    except Exception:  # pragma: no cover - defensive import guard
        JsonWebSignature = None
    try:
        from authlib.jose.rfc7516.jwe import JsonWebEncryption
    except Exception:  # pragma: no cover - defensive import guard
        JsonWebEncryption = None

    if JsonWebSignature is not None and alg in JsonWebSignature.ALGORITHMS_REGISTRY:
        return JsonWebSignature.ALGORITHMS_REGISTRY[alg]
    if JsonWebEncryption is not None and alg in JsonWebEncryption.ALG_REGISTRY:
        return JsonWebEncryption.ALG_REGISTRY[alg]
    return None


def _filter_keys_by_params(keys, **params):
    _use = params.get("use")
    _alg = params.get("alg")

    for key in keys:
        designed_use = key.tokens.get("use")
        if designed_use and _use and designed_use != _use:
            continue

        designed_alg = key.tokens.get("alg")
        if designed_alg and _alg and designed_alg != _alg:
            continue

        yield key
