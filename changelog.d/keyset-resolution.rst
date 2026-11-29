Added
~~~~~

- ``authlib.jose.KeySet`` gains ``replace(keys)`` and
  ``resolve(header, operation)``. ``replace`` validates and copies the new
  key sequence before swapping it atomically and increments a
  ``generation`` attribute; a failed replacement raises
  ``authlib.jose.errors.KeySelectionError`` and leaves the previous set
  untouched. ``resolve`` selects exactly one key for the ``verify``,
  ``sign``, ``decrypt`` or ``encrypt`` operations, requiring ``alg`` in the
  header and honoring ``kid``, ``use``, ``key_ops``, the declared ``alg``
  and the key type. Duplicated ``kid`` values, zero or several candidates
  now raise ``KeySelectionError`` instead of silently falling back to the
  first key.
- ``JsonWebSignature`` (compact and JSON), ``JsonWebEncryption`` (compact
  and JSON) and ``JsonWebToken.decode`` use the same resolution path when
  they receive a ``KeySet``. Multi-signature and multi-recipient JSON
  serializations pin one generation view for the whole call, so a key
  rotation cannot mix keys from two generations. Plain keys, callables and
  dict/list JWKS keep their previous behavior.
