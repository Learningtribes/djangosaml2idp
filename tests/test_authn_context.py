from django.test import SimpleTestCase
from saml2.authn_context import PASSWORD
from saml2.samlp import authn_request_from_string

from djangosaml2idp.authn_context import resolve_authn_context_accr

AUTHN_REQUEST_XML = """<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
  xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
  ID="id" Version="2.0" IssueInstant="2020-01-01T00:00:00Z"
  Destination="https://idp.example/sso/post"
  AssertionConsumerServiceURL="https://sp.example/acs/post"
  ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">
  <saml:Issuer>https://sp.example/saml</saml:Issuer>
  <samlp:RequestedAuthnContext Comparison="exact">
    <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>
  </samlp:RequestedAuthnContext>
</samlp:AuthnRequest>"""


class ResolveAuthnContextAccrTests(SimpleTestCase):
    def test_resolves_requested_authn_context_element_to_uri(self):
        request = authn_request_from_string(AUTHN_REQUEST_XML)
        accr = resolve_authn_context_accr(request.requested_authn_context)
        self.assertEqual(accr, "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport")

    def test_defaults_to_password_when_missing(self):
        self.assertEqual(resolve_authn_context_accr(None), PASSWORD)

    def test_blank_authn_context_class_ref_falls_back_to_password(self):
        request = authn_request_from_string(
            AUTHN_REQUEST_XML.replace(
                "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
                "   ",
            )
        )
        self.assertEqual(resolve_authn_context_accr(request.requested_authn_context), PASSWORD)