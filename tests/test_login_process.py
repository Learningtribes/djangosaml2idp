import base64
import tempfile
import uuid
from pathlib import Path

from django.contrib.auth.models import User
from django.test import Client, TestCase, override_settings
from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT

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

class RedirectSignatureTests(TestCase):
    """HTTP-Redirect AuthnRequest SigAlg/Signature verification (Gate 2 security)."""

    def setUp(self):
        from datetime import datetime, timedelta, timezone
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.x509.oid import NameOID

        self.user = User.objects.create_user(username="siglearner", email="sigler@example.com", password="test-pass")
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sp.example")])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=365))
            .sign(key, hashes.SHA256())
        )
        self.key = key
        cert_b64 = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii")

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        metadata_path = Path(tmp.name) / "sp-metadata.xml"
        metadata_path.write_text(
            '<?xml version="1.0"?>\n'
            '<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example/saml">\n'
            '  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">\n'
            '    <KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
            '<ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>\n'
            '    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
            'Location="https://sp.example/acs/post" index="0"/>\n'
            '    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" '
            'Location="https://sp.example/acs/redirect" index="1"/>\n'
            '  </SPSSODescriptor>\n'
            '</EntityDescriptor>\n' % cert_b64,
            encoding="utf-8",
        )
        key_file = Path(tmp.name) / "idp.key"
        key_file.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        cert_file = Path(tmp.name) / "idp.crt"
        cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

        self.config = idp_config_with_local_sp_metadata()
        self.config["metadata"] = {"local": [str(metadata_path)]}
        self.config["key_file"] = str(key_file)
        self.config["cert_file"] = str(cert_file)
        self.config["service"]["idp"]["want_authn_requests_signed"] = True

    def _redirect_request(self, sign=True, relay_state=""):
        import re
        import zlib
        from urllib.parse import urlencode

        xml = (FIXTURES / "authn_request_with_context.xml").read_text(encoding="utf-8")
        xml = xml.replace("https://idp.example/sso/post", "https://idp.example/sso/redirect")
        xml = xml.replace("https://sp.example/acs/post", "https://sp.example/acs/redirect")
        xml = xml.replace(
            "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
            "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
        )
        xml = re.sub(r'ID="[^"]+"', 'ID="_redirect_%s"' % uuid.uuid4().hex, xml, count=1)
        saml_request = base64.b64encode(zlib.compress(xml.encode("utf-8"))[2:-4]).decode("ascii")
        if not sign:
            return saml_request, None, None
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        sigalg = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
        # HTTP-Redirect signature input order is SAMLRequest, RelayState (when present), SigAlg.
        signed = "SAMLRequest=" + urlencode({"x": saml_request})[2:]
        if relay_state:
            signed += "&RelayState=" + urlencode({"x": relay_state})[2:]
        signed += "&SigAlg=" + urlencode({"x": sigalg})[2:]
        signature = base64.b64encode(self.key.sign(signed.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())).decode("ascii")
        return saml_request, sigalg, signature

    def _login(self, saml_request, sigalg, signature, relay_state=""):
        client = Client()
        client.force_login(self.user)
        session = client.session
        session["SAMLRequest"] = saml_request
        session["SAMLBinding"] = BINDING_HTTP_REDIRECT
        session["RelayState"] = relay_state
        if sigalg is not None:
            session["SigAlg"] = sigalg
            session["Signature"] = signature
        session.save()
        with override_settings(SAML_IDP_CONFIG=self.config):
            return client.get("/idp/login/process/")

    def test_signed_redirect_request_is_accepted(self):
        response = self._login(*self._redirect_request())
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"SAMLResponse", response.content)

    def test_tampered_redirect_signature_is_rejected(self):
        saml_request, sigalg, signature = self._redirect_request()
        tampered = signature[:-4] + ("AAAA" if signature[-4:] != "AAAA" else "BBBB")
        response = self._login(saml_request, sigalg, tampered)
        self.assertEqual(response.status_code, 400)

    def test_unsigned_redirect_request_is_rejected_when_signed_requests_required(self):
        response = self._login(*self._redirect_request(sign=False))
        self.assertEqual(response.status_code, 400)

    def test_signed_redirect_request_with_relay_state_is_accepted(self):
        # RelayState is part of the HTTP-Redirect signed query when present, and must be
        # carried through to the SP's POST response.
        relay_state = "https://sp.example/after-login?next=1"
        saml_request, sigalg, signature = self._redirect_request(relay_state=relay_state)
        response = self._login(saml_request, sigalg, signature, relay_state=relay_state)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"SAMLResponse", response.content)
        self.assertIn(b'name="RelayState"', response.content)
        self.assertIn(relay_state.encode("ascii"), response.content)
