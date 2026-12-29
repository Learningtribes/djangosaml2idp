Security follow-ups (py3-master IdP)
======================================

HTTP-Redirect binding signature verification
--------------------------------------------

``login_process`` now hands the ``RelayState`` / ``SigAlg`` / ``Signature`` values stored
by ``sso_entry`` to pysaml2 only for HTTP-Redirect binding
(``parse_authn_request(..., binding=BINDING_HTTP_REDIRECT, sigalg=..., signature=...)``).
pysaml2's ``AuthnRequest.loads`` then performs the HTTP-Redirect signature check and
rejects a bad or missing signature with ``IncorrectlySigned``.

The check is enforced by pysaml2 when the IdP config sets
``service.idp.want_authn_requests_signed: true``. That policy switch has not been
turned on in platform settings yet: it must be aligned with what the active SPs
actually sign.

**Verified (2026-12-29):** signed redirect AuthnRequest accepted; tampered signature
rejected with 400; unsigned redirect rejected when ``want_authn_requests_signed`` is true;
a signed redirect request with a non-empty ``RelayState`` is accepted and the value is
returned in the POST response form (``RelayState`` is part of the HTTP-Redirect signed
query when present).
Tests: ``tests/test_login_process.py::RedirectSignatureTests``.

``docs/security-followups.rst`` in the IdP repository; platform migration gates in
``py313-post-pr8-followup-plan`` (F8-SEC).
