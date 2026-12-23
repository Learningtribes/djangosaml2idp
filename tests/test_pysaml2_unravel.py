"""Contract tests for pysaml2 HTTP binding decode (platform pins 7.5.5+hawthorn.1)."""

import base64

from django.test import SimpleTestCase
from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT
from saml2.entity import Entity


class Pysaml2UnravelTests(SimpleTestCase):
    def test_unravel_post_accepts_plain_base64(self):
        payload = base64.b64encode(b"<samlp:AuthnRequest/>")
        result = Entity.unravel(payload.decode("ascii"), BINDING_HTTP_POST)
        self.assertEqual(result, b"<samlp:AuthnRequest/>")

    def test_unravel_redirect_deflate_roundtrip(self):
        from saml2.s_utils import deflate_and_base64_encode

        xml = b"<samlp:AuthnRequest xmlns:samlp='urn:oasis:names:tc:SAML:2.0:protocol'/>"
        encoded = deflate_and_base64_encode(xml)
        decoded = Entity.unravel(encoded, BINDING_HTTP_REDIRECT)
        self.assertIn(b"AuthnRequest", decoded)