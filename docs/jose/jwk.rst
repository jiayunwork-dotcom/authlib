.. _jwk_guide:

JSON Web Key (JWK)
==================

.. important::

    We are splitting the ``jose`` module into a separated package. You may be
    interested in joserfc_.

.. _joserfc: https://jose.authlib.org/en/dev/guide/jwk/

.. module:: authlib.jose
    :noindex:

A JSON Web Key (JWK) is a JavaScript Object Notation (JSON) data structure
that represents a cryptographic key. An example would help a lot::

    {
      "kty": "EC",
      "crv": "P-256",
      "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
      "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
      "kid": "iss-a"
    }

This is an Elliptic Curve Public Key represented by JSON data structure.
:meth:`JsonWebKey.import_key` will convert PEM, JSON, bytes into these keys:

1. :class:`OctKey`
2. :class:`RSAKey`
3. :class:`ECKey`
4. :class:`OKPKey`

Algorithms for ``kty`` (Key Type) is defined by :ref:`specs/rfc7518`.
Import a key with::

    from authlib.jose import JsonWebKey

    key_data = read_file('public.pem')
    key = JsonWebKey.import_key(key_data, {'kty': 'RSA'})

    key.as_dict()
    key.as_json()

You may pass extra parameters into ``import_key`` method, available parameters can
be found on :rfc:`7517#section-4`.

Key Set Rotation and Resolution
-------------------------------

A :class:`KeySet` holds the keys used to verify, sign, encrypt or decrypt
JOSE objects. It can be rotated atomically with :meth:`KeySet.replace`: the
new sequence is validated and copied before the stored keys are swapped, and
every successful replacement increments ``KeySet.generation``. A failed
replacement raises :class:`authlib.jose.errors.KeySelectionError` and leaves
the previous set untouched::

    from authlib.jose import JsonWebKey, KeySet

    key_set = JsonWebKey.import_key_set(jwks_data)
    old_generation = key_set.generation

    # validation happens first; on failure the old set is still in place
    key_set.replace(JsonWebKey.import_key_set(new_jwks_data).keys)
    assert key_set.generation == old_generation + 1

When a JWS, JWE or JWT entry point receives a :class:`KeySet`, it resolves
the key with :meth:`KeySet.resolve` instead of blindly picking the first key.
``resolve(header, operation)`` accepts the operations ``verify``, ``sign``,
``decrypt`` and ``encrypt``, requires an ``alg`` in the header and:

- when the header contains a ``kid``, only keys with that kid are considered;
- without a ``kid``, the key is only returned when it is the unique key that
  fits the request;
- each candidate is checked against its ``use``, ``key_ops``, declared
  ``alg`` and key type;
- duplicated ``kid`` values, missing candidates or several candidates raise
  :class:`~authlib.jose.errors.KeySelectionError`.

The JWS/JWE compact and JSON entry points and :meth:`JsonWebToken.decode`
all use this single resolution path. Multi-signature and multi-recipient
JSON serializations pin one generation view for the whole call, so a
rotation taking place during the call cannot mix keys from two generations::

    from authlib.jose import JsonWebSignature, KeySelectionError

    jws = JsonWebSignature()
    data = jws.deserialize_compact(token, key_set)

    # rotating the set never affects an already running verification
    key_set.replace(new_keys)

    # ambiguous or unusable keys are reported explicitly, never guessed
    try:
        jws.deserialize_compact(token, key_set)
    except KeySelectionError as error:
        print(error.reason)

