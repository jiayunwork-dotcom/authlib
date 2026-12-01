Added
~~~~~

- ``authlib.jose`` now ships ``CriticalHeaderPolicy`` for enforcing the
  must-understand semantics of the JOSE ``crit`` header parameter.
  Register extension headers with ``register(name, checker)`` and inspect
  the current policy generation with ``generation``; invalid or duplicate
  registrations raise ``KeySelectionError`` without modifying the policy.
  ``JsonWebSignature.deserialize_compact``,
  ``JsonWebSignature.deserialize_json``,
  ``JsonWebEncryption.deserialize_compact``,
  ``JsonWebEncryption.deserialize_json`` and ``JsonWebToken.decode`` accept
  an optional ``critical`` parameter, as do the matching ``serialize_*``
  methods. A malformed or unrecognized ``crit`` entry, or a checker that
  rejects the complete header, raises ``CriticalHeaderError``. Each parse or
  serialization captures one immutable policy view, so multi-signature JWS
  and multi-recipient JWE objects are always evaluated against a single
  generation. Calls without ``critical`` and objects without ``crit`` keep
  their previous behavior.
