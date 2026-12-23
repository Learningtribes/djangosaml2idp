Security follow-ups (py3-master IdP)
======================================

HTTP-Redirect binding signature verification
--------------------------------------------

``login_process`` does **not** verify ``SigAlg`` / ``Signature`` on HTTP-Redirect
AuthnRequests. Verification code from the original upstream fork remains removed
(disabled since the LT 0.3.x line).

``sso_entry`` stores redirect signature parameters in the session when present and
clears them when a request omits them, but no consumer validates them today.

**Tracking:** treat as **F8-SEC** / authorized IdP acceptance work: implement redirect
signature verification (or explicitly reject unsigned redirect binding) with
positive and negative tests against production SP behavior.

``docs/security-followups.rst`` in the IdP repository; platform migration gates in
``py313-post-pr8-followup-plan`` (F8-SEC).