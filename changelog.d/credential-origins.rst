Added
~~~~~

- ``requests_client.OAuth2Session``, ``httpx_client.OAuth2Client`` and
  ``httpx_client.AsyncOAuth2Client`` accept a ``credential_origins``
  constructor argument: a dict with exactly the ``resource`` and ``token``
  keys mapping to lists of ``https://host[:port]`` origins (ASCII host,
  case-insensitive, omitted port compared as ``443``). The configuration is
  validated and copied at construction; invalid values raise ``ValueError``
  and an empty list rejects that class of requests. The ``resource`` list is
  enforced on the first built-in bearer request (before automatic token
  refresh), on every redirect hop and on ``response.next`` /
  ``response.next_request`` re-sent through ``send``; the ``token`` list is
  enforced by ``fetch_token`` and ``refresh_token`` against the actually
  sent URL (including refresh-hook rewrites), and token redirect chains are
  pinned to their first origin. Disallowed, non-HTTPS or user-info URLs raise
  ``OAuthError(error="untrusted_origin")`` before reaching the transport.
  Interleaved chains keep separate checks via per-chain context and
  request-bound chain stamps. ``credential_origins=None`` (the default),
  ``withhold_token=True`` and explicit ``auth`` calls keep the previous
  behaviour. Documentation is added to the HTTP clients guide.
