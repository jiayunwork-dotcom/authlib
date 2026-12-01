.. _jose_critical_header:

Critical Header Policy (``crit``)
=================================

.. module:: authlib.jose
    :noindex:

The ``crit`` (critical) header parameter, defined by
:rfc:`7515#section-4.1.11` and :rfc:`7516#section-4.1.13`, lists extension
header parameters that the receiving implementation **MUST** understand and
process. A JOSE object whose ``crit`` list contains a name that is not
recognized must be rejected instead of being accepted silently.

:class:`CriticalHeaderPolicy` is a registry of the extension header
parameters your application understands. Every registered name is paired
with a ``checker`` callable that decides, for a concrete header, whether the
extension is acceptable. Pass the policy to any JWS, JWE or JWT entry point
through its optional ``critical`` parameter to enforce must-understand
semantics.

Building a policy
-----------------

Register an extension with :meth:`CriticalHeaderPolicy.register`. The
checker receives the complete JOSE header (protected and unprotected
parameters merged) and must return a truthy value to accept it::

    from authlib.jose import CriticalHeaderPolicy

    policy = CriticalHeaderPolicy()

    def understand_example_extension(header):
        # the name is guaranteed to be present in the header when the
        # checker is invoked
        return header["http://example.com/ext"] in ("v1", "v2")

    policy.register(
        "http://example.com/ext",
        understand_example_extension,
    )

Each successful registration starts a new :attr:`CriticalHeaderPolicy.generation`.
The generation starts at ``0`` and is incremented by one per registration::

    assert policy.generation == 1

Registration rules:

- the name must be a non-empty string;
- a name can only be registered once;
- the checker must be callable.

Any violation raises :class:`KeySelectionError` and leaves the policy
unchanged — a failed registration never replaces an existing checker and
never bumps the generation::

    from authlib.jose import KeySelectionError

    try:
        policy.register("http://example.com/ext", other_checker)
    except KeySelectionError as error:
        print(error)  # the original registration is still in place

Before a parse or a serialization starts, the entry point calls
:meth:`CriticalHeaderPolicy.view` once and keeps the returned immutable
:class:`CriticalHeaderPolicyView` for the whole operation. Registrations
made later do not affect that view, which is what guarantees that every
signature of a JWS JSON Serialization and every recipient of a JWE JSON
Serialization are evaluated against the same generation.

What gets validated
-------------------

When a header contains ``crit``, the policy view validates that:

1. ``crit`` is a non-empty array of unique strings;
2. every listed name also appears in the same JOSE header;
3. every listed name has been registered on the policy;
4. the registered checker returns a truthy value when called with the
   complete header.

Any failure raises :class:`CriticalHeaderError`. Headers without a
``crit`` parameter are processed normally, regardless of the policy.

JWS
---

Both compact and JSON entry points of :class:`JsonWebSignature` accept the
optional ``critical`` parameter::

    from authlib.jose import CriticalHeaderError, JsonWebSignature

    jws = JsonWebSignature()

    token = jws.serialize_compact(
        {
            "alg": "HS256",
            "crit": ["http://example.com/ext"],
            "http://example.com/ext": "v1",
        },
        b"hello",
        "secret",
        critical=policy,
    )

    data = jws.deserialize_compact(token, "secret", critical=policy)

The same parameter works with :meth:`JsonWebSignature.serialize_json` and
:meth:`JsonWebSignature.deserialize_json`. For a general JWS JSON
Serialization with several signatures, one immutable view is shared across
all of them, so registering a new extension while one signature is being
checked cannot make a later signature pass against a different policy
generation.

JWE
---

:class:`JsonWebEncryption` exposes the same parameter on
:meth:`JsonWebEncryption.serialize_compact`,
:meth:`JsonWebEncryption.deserialize_compact`,
:meth:`JsonWebEncryption.serialize_json` and
:meth:`JsonWebEncryption.deserialize_json`::

    jwe = JsonWebEncryption()
    data = jwe.deserialize_compact(token, private_key, critical=policy)

For a JWE JSON Serialization with multiple recipients, each recipient is
checked against the merged view of the protected, shared unprotected and
per-recipient headers using the same immutable view. The check runs before
any recipient key is tried, so an unrecognized critical extension rejects
the whole JWE rather than silently falling through to another recipient.

JWT
---

:meth:`JsonWebToken.decode` forwards the policy to the underlying JWS or
JWE deserializer, so signed and encrypted tokens are handled identically::

    from authlib.jose import JsonWebToken

    jwt = JsonWebToken(["HS256"])
    claims = jwt.decode(token, "secret", critical=policy)

Serialization also enforces the policy
--------------------------------------

Passing ``critical`` to a ``serialize_*`` entry point applies the same
checks before the signature or ciphertext is produced. This stops an
application from emitting objects it would itself refuse to parse::

    # raises CriticalHeaderError: "unknown-ext" is not registered
    jws.serialize_compact(
        {"alg": "HS256", "crit": ["unknown-ext"], "unknown-ext": 1},
        b"hello",
        "secret",
        critical=policy,
    )

Backward compatibility
----------------------

- Calls that do not pass ``critical`` keep their historical behavior,
  including the legacy ``crit`` validation of
  :class:`JsonWebSignature`.
- Objects without a ``crit`` header are unaffected by the policy.
- All five entry points — JWS compact/JSON, JWE compact/JSON and JWT
  ``decode`` — reach the same conclusion for the same header, because they
  share the same :class:`CriticalHeaderPolicyView` logic.

Exceptions
----------

.. autoclass:: KeySelectionError
    :noindex:

.. autoclass:: CriticalHeaderError
    :noindex:
