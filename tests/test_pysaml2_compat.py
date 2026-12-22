import base64

from django.test import SimpleTestCase
from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT

from djangosaml2idp.pysaml2_compat import ensure_entity_unravel_patch, unravel_message


class Pysaml2CompatTests(SimpleTestCase):
    def test_unravel_post_accepts_plain_base64(self):
        payload = base64.b64encode(b"<samlp:AuthnRequest/>")
        result = unravel_message(payload.decode("ascii"), BINDING_HTTP_POST)
        self.assertEqual(result, b"<samlp:AuthnRequest/>")

    def test_entity_unravel_patch_is_idempotent(self):
        ensure_entity_unravel_patch()
        ensure_entity_unravel_patch()

    def test_unravel_redirect_deflate_roundtrip(self):
        from saml2.s_utils import deflate_and_base64_encode

        xml = b"<samlp:AuthnRequest xmlns:samlp='urn:oasis:names:tc:SAML:2.0:protocol'/>"
        encoded = deflate_and_base64_encode(xml)
        decoded = unravel_message(encoded, BINDING_HTTP_REDIRECT)
        self.assertIn(b"AuthnRequest", decoded)