"""Critical Header Policy for JOSE objects.

The "crit" (critical) header parameter defined by :rfc:`7515#section-4.1.11`
and :rfc:`7516#section-4.1.13` declares extension header parameters that an
implementation MUST understand and process. Unknown names listed in "crit"
must cause the JOSE object to be rejected.

:class:`CriticalHeaderPolicy` keeps a registry of extension header names and
the checkers that understand them. Parsing and serialization entry points
accept an optional policy and reject any object whose "crit" list contains
names that are absent from the header, unregistered, or rejected by the
registered checker.
"""

from types import MappingProxyType

from .errors import CriticalHeaderError
from .errors import KeySelectionError


class CriticalHeaderPolicyView:
    """Immutable snapshot of a :class:`CriticalHeaderPolicy`.

    A view is captured at the beginning of each parse or serialization call.
    Registrations made while a multi-signature JWS or multi-recipient JWE is
    being processed do not affect the view, so a single call always evaluates
    every header against the same policy generation.

    Instances are created by :meth:`CriticalHeaderPolicy.view`; the
    constructor is not part of the public API.
    """

    def __init__(self, generation, checkers):
        self._generation = generation
        self._checkers = MappingProxyType(dict(checkers))

    @property
    def generation(self):
        """Policy generation this view was captured at."""
        return self._generation

    @property
    def checkers(self):
        """Immutable mapping of registered extension names to checkers."""
        return self._checkers

    def check(self, header):
        """Validate the "crit" parameter of a complete JOSE header.

        Headers without a "crit" parameter are accepted unchanged. When
        "crit" is present, it must be a non-empty list of unique strings,
        every listed name must occur in ``header``, and the checker
        registered for each name must return a truthy value when called with
        the complete header.

        :param header: complete (merged) JOSE header
        :raise CriticalHeaderError: if any of the requirements above fail
        """
        if not isinstance(header, dict) or "crit" not in header:
            return

        crit = header["crit"]
        if (
            not isinstance(crit, list)
            or not crit
            or not all(isinstance(name, str) for name in crit)
            or len(set(crit)) != len(crit)
        ):
            raise CriticalHeaderError(
                description=("'crit' must be a non-empty array of unique strings")
            )

        for name in crit:
            if name not in header:
                raise CriticalHeaderError(
                    description=(f"Critical header '{name}' is missing from the header")
                )

            checker = self._checkers.get(name)
            if checker is None:
                raise CriticalHeaderError(
                    description=(f"Critical header '{name}' is not registered")
                )

            if not checker(header):
                raise CriticalHeaderError(
                    description=(
                        f"Checker for critical header '{name}' rejected the header"
                    )
                )


class CriticalHeaderPolicy:
    """Registry of extension header parameters usable in "crit" lists.

    Extension headers are registered with :meth:`register`; each registration
    is paired with a ``checker`` callable that receives the complete JOSE
    header and returns a truthy value when the extension is understood and
    accepted. Every successful registration starts a new policy
    :attr:`generation`. A failed registration leaves the policy untouched.
    """

    def __init__(self):
        self._checkers = {}
        self._generation = 0

    @property
    def generation(self):
        """Current policy generation.

        The generation starts at ``0`` and is incremented by every successful
        :meth:`register` call.
        """
        return self._generation

    def register(self, name, checker):
        """Register an extension header parameter.

        :param name: non-empty name of the extension header parameter
        :param checker: callable taking the complete JOSE header and
            returning a truthy value when the extension is accepted
        :raise KeySelectionError: if ``name`` is not a non-empty string, is
            already registered, or ``checker`` is not callable. The policy is
            not modified when this happens.
        """
        if not isinstance(name, str) or not name:
            raise KeySelectionError(
                description="Critical header name must be a non-empty string"
            )
        if name in self._checkers:
            raise KeySelectionError(
                description=f"Critical header '{name}' is already registered"
            )
        if not callable(checker):
            raise KeySelectionError(
                description=(f"Checker for critical header '{name}' must be callable")
            )
        self._checkers[name] = checker
        self._generation += 1

    def view(self):
        """Return an immutable snapshot of the current policy.

        The returned :class:`CriticalHeaderPolicyView` is unaffected by later
        registrations, which makes it safe to share across every signature or
        recipient processed by a single parse call.
        """
        return CriticalHeaderPolicyView(self._generation, self._checkers)
