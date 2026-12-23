from saml2.authn_context import PASSWORD


def resolve_authn_context_accr(requested_authn_context):
    """
    Return a hashable SAML authn context class-ref URI for AuthnBroker.

    pysaml2 exposes ``requested_authn_context`` as a ``RequestedAuthnContext`` object,
    not a URI string suitable for ``authn_context_class_ref()``.
    """
    if not requested_authn_context:
        return PASSWORD
    if isinstance(requested_authn_context, str):
        return requested_authn_context
    refs = getattr(requested_authn_context, "authn_context_class_ref", None)
    if not refs:
        return PASSWORD
    first = refs[0] if isinstance(refs, list) else refs
    text = (getattr(first, "text", None) or "").strip()
    if text:
        return text
    return PASSWORD