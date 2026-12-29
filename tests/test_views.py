from django.test import Client, SimpleTestCase, TestCase

from djangosaml2idp.processors import BaseProcessor
from djangosaml2idp.views import get_processor


class ViewHelperTests(SimpleTestCase):
    def test_get_processor_defaults_to_base_processor(self):
        processor = get_processor({})
        self.assertIsInstance(processor, BaseProcessor)

    def test_get_processor_resolves_custom_path(self):
        processor = get_processor({"processor": "djangosaml2idp.processors.BaseProcessor"})
        self.assertIsInstance(processor, BaseProcessor)

    def test_get_processor_raises_on_invalid_path(self):
        with self.assertRaises(ImportError):
            get_processor({"processor": "djangosaml2idp.processors.DoesNotExist"})


class SsoEntryTests(TestCase):
    def test_sso_redirect_without_saml_request_returns_400(self):
        response = Client().get("/idp/sso/redirect")
        self.assertEqual(response.status_code, 400)

    def test_sso_redirect_records_redirect_binding(self):
        client = Client()
        response = client.get(
            "/idp/sso/redirect",
            {"SAMLRequest": "encoded-request", "RelayState": "relay"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            client.session["SAMLBinding"],
            "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
        )
        self.assertEqual(client.session["RelayState"], "relay")

    def test_sso_post_records_post_binding(self):
        client = Client()
        response = client.post(
            "/idp/sso/post",
            {"SAMLRequest": "encoded-request", "RelayState": "relay2"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            client.session["SAMLBinding"],
            "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
        )
        self.assertEqual(client.session["RelayState"], "relay2")

    def test_sso_post_clears_stale_redirect_signature_session_keys(self):
        client = Client()
        session = client.session
        session["SigAlg"] = "alg"
        session["Signature"] = "sig"
        session.save()

        response = client.post("/idp/sso/post", {"SAMLRequest": "encoded-request"})
        self.assertEqual(response.status_code, 302)
        self.assertNotIn("SigAlg", client.session)
        self.assertNotIn("Signature", client.session)