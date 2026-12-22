"""Binding helpers for pysaml2 (platform pins 7.5.5+hawthorn.1)."""

import base64
import zlib

from saml2 import (
    BINDING_HTTP_ARTIFACT,
    BINDING_HTTP_POST,
    BINDING_HTTP_REDIRECT,
    BINDING_SOAP,
    BINDING_URI,
)
from saml2 import soap
from saml2.entity import Entity, UnknownBinding
from saml2.s_utils import UnravelError, decode_base64_and_inflate

_ENTITY_UNRAVEL_PATCHED = False


def unravel_message(txt: str, binding: str, msgtype: str = "response") -> bytes:
    """Decode SAML from HTTP-Redirect/POST/Artifact/SOAP bindings."""
    if binding not in (
        BINDING_HTTP_REDIRECT,
        BINDING_HTTP_POST,
        BINDING_SOAP,
        BINDING_URI,
        BINDING_HTTP_ARTIFACT,
        None,
    ):
        raise UnknownBinding(f"Don't know how to handle '{binding}'")
    try:
        if binding == BINDING_HTTP_REDIRECT:
            xmlstr = decode_base64_and_inflate(txt)
        elif binding == BINDING_HTTP_POST:
            try:
                xmlstr = decode_base64_and_inflate(txt)
            except zlib.error:
                xmlstr = base64.b64decode(txt)
        elif binding == BINDING_SOAP:
            parser = getattr(soap, f"parse_soap_enveloped_saml_{msgtype}")
            xmlstr = parser(txt)
        elif binding == BINDING_HTTP_ARTIFACT:
            xmlstr = base64.b64decode(txt)
        else:
            xmlstr = txt
    except Exception as exc:
        raise UnravelError(f"Unravelling binding '{binding}' failed") from exc
    return xmlstr


def ensure_entity_unravel_patch() -> None:
    """Idempotently patch Entity.unravel for POST payloads that are raw base64."""
    global _ENTITY_UNRAVEL_PATCHED
    if _ENTITY_UNRAVEL_PATCHED:
        return
    Entity.unravel = staticmethod(unravel_message)
    _ENTITY_UNRAVEL_PATCHED = True


def reset_entity_unravel_patch_for_tests() -> None:
    """Test helper: allow re-applying the patch after manual Entity.unravel replacement."""
    global _ENTITY_UNRAVEL_PATCHED
    _ENTITY_UNRAVEL_PATCHED = False
    ensure_entity_unravel_patch()