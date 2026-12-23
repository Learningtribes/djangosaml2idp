import base64
from pathlib import Path

from django.contrib.auth.models import User
from django.test import Client, TestCase, override_settings
from saml2 import BINDING_HTTP_POST

from tests.idp_config import idp_config_with_local_sp_metadata

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class LoginProcessTests(TestCase):
    def test_login_process_with_requested_authn_context_returns_saml_response_form(self):
        user = User.objects.create_user(username="learner", email="learner@example.com", password="test-pass")
        authn_xml = (FIXTURES / "authn_request_with_context.xml").read_text(encoding="utf-8")
        saml_request = base64.b64encode(authn_xml.encode("utf-8")).decode("ascii")

        client = Client()
        client.force_login(user)
        session = client.session
        session["SAMLRequest"] = saml_request
        session["SAMLBinding"] = BINDING_HTTP_POST
        session["RelayState"] = ""
        session.save()

        with override_settings(SAML_IDP_CONFIG=idp_config_with_local_sp_metadata()):
            response = client.get("/idp/login/process/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"SAMLResponse", response.content)