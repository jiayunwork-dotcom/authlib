from ..base import OAuth2Error

__all__ = [
    "InvalidRequestUriError",
]


class InvalidRequestUriError(OAuth2Error):
    """The ``request_uri`` returned in the authorization request is invalid,
    unknown, expired, already used, or was issued to another client.

    :rfc:`9126#section-2.3`
    """

    error = "invalid_request_uri"
    description = (
        "The request_uri in the authorization request is invalid or has expired."
    )
    status_code = 400
