import base64
import html
import re
import shutil
import tempfile
import uuid
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
from django.contrib.auth.models import User
from django.test import Client, TestCase, override_settings
from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT, samlp
from saml2.sigver import CryptoBackendXmlSec1, pre_signature_part

from tests.idp_config import idp_config_with_local_sp_metadata

FIXTURES = Path(__file__).resolve().parent / "fixtures"
DEFAULT_SIGALG = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
SIGALG_SHA1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
SIGALG_SHA224 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224"
SIGALG_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
SIGALG_SHA512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
SIGALG_UNSUPPORTED = "http://example.invalid/xmlsig#rsa-unsupported"
XMLSEC_DIGEST_SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
SIGALG_HASHES = {
    SIGALG_SHA1: hashes.SHA1(),
    SIGALG_SHA224: hashes.SHA224(),
    DEFAULT_SIGALG: hashes.SHA256(),
    SIGALG_SHA384: hashes.SHA384(),
    SIGALG_SHA512: hashes.SHA512(),
}


def _make_key_and_cert(common_name):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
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
    return key, cert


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
        self.user = User.objects.create_user(username="siglearner", email="sigler@example.com", password="test-pass")
        self.key, cert = _make_key_and_cert("sp.example")
        self.rotated_key, rotated_cert = _make_key_and_cert("sp.example-rotated")
        self.cert_b64 = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii")
        rotated_cert_b64 = base64.b64encode(
            rotated_cert.public_bytes(serialization.Encoding.DER)
        ).decode("ascii")

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        metadata_path = Path(tmp.name) / "sp-metadata.xml"
        metadata_path.write_text(
            '<?xml version="1.0"?>\n'
            '<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example/saml">\n'
            '  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">\n'
            '    <KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
            '<ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>\n'
            '    <KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
            '<ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>\n'
            '    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
            'Location="https://sp.example/acs/post" index="0"/>\n'
            '    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" '
            'Location="https://sp.example/acs/redirect" index="1"/>\n'
            '  </SPSSODescriptor>\n'
            '</EntityDescriptor>\n' % (self.cert_b64, rotated_cert_b64),
            encoding="utf-8",
        )
        self.key_file = Path(tmp.name) / "idp.key"
        self.key_file.write_bytes(
            self.key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        self.cert_file = Path(tmp.name) / "idp.crt"
        self.cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

        self.config = idp_config_with_local_sp_metadata()
        self.config["metadata"] = {"local": [str(metadata_path)]}
        self.config["key_file"] = str(self.key_file)
        self.config["cert_file"] = str(self.cert_file)
        self.config["service"]["idp"]["want_authn_requests_signed"] = True
        self.xmlsec_binary = shutil.which("xmlsec1")
        if self.xmlsec_binary:
            self.config["xmlsec_binary"] = self.xmlsec_binary

    def _redirect_request(
        self,
        sign=True,
        relay_state="",
        sigalg=DEFAULT_SIGALG,
        key=None,
        destination="https://idp.example/sso/redirect",
        issuer=None,
    ):
        xml = (FIXTURES / "authn_request_with_context.xml").read_text(encoding="utf-8")
        xml = xml.replace("https://idp.example/sso/post", destination)
        xml = xml.replace("https://sp.example/acs/post", "https://sp.example/acs/redirect")
        xml = xml.replace(
            "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
            "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
        )
        if issuer:
            xml = xml.replace(
                "<saml:Issuer>https://sp.example/saml</saml:Issuer>",
                "<saml:Issuer>%s</saml:Issuer>" % issuer,
            )
        xml = re.sub(r'ID="[^"]+"', 'ID="_redirect_%s"' % uuid.uuid4().hex, xml, count=1)
        saml_request = base64.b64encode(zlib.compress(xml.encode("utf-8"))[2:-4]).decode("ascii")
        if not sign:
            return saml_request, None, None
        # HTTP-Redirect signature input order is SAMLRequest, RelayState (when present), SigAlg.
        signed = "SAMLRequest=" + urlencode({"x": saml_request})[2:]
        if relay_state:
            signed += "&RelayState=" + urlencode({"x": relay_state})[2:]
        signed += "&SigAlg=" + urlencode({"x": sigalg})[2:]
        hash_alg = SIGALG_HASHES.get(sigalg, hashes.SHA256())
        signing_key = key or self.key
        signature = base64.b64encode(
            signing_key.sign(signed.encode("ascii"), padding.PKCS1v15(), hash_alg)
        ).decode("ascii")
        return saml_request, sigalg, signature

    def _post_request(self, signed=False, tamper=False):
        xml = (FIXTURES / "authn_request_with_context.xml").read_text(encoding="utf-8")
        xml = re.sub(r'ID="[^"]+"', 'ID="_post_%s"' % uuid.uuid4().hex, xml, count=1)
        if not signed:
            return base64.b64encode(xml.encode("utf-8")).decode("ascii")
        if not self.xmlsec_binary:
            self.skipTest("xmlsec1 is required for signed POST AuthnRequest tests")
        request_obj = samlp.authn_request_from_string(xml)
        request_obj.signature = pre_signature_part(
            request_obj.id,
            self.cert_b64,
            1,
            sign_alg=DEFAULT_SIGALG,
            digest_alg=XMLSEC_DIGEST_SHA256,
        )
        xmlsec = CryptoBackendXmlSec1(self.xmlsec_binary)
        signed_xml = xmlsec.sign_statement(
            str(request_obj), "AuthnRequest", str(self.key_file), request_obj.id
        )
        if tamper:
            signed_xml = signed_xml.replace(
                "PasswordProtectedTransport", "PasswordProtectedTransport_TAMPERED", 1
            )
        return base64.b64encode(signed_xml.encode("utf-8")).decode("ascii")

    def _login(
        self,
        saml_request,
        sigalg,
        signature,
        relay_state="",
        binding=BINDING_HTTP_REDIRECT,
    ):
        client = Client()
        client.force_login(self.user)
        session = client.session
        session["SAMLRequest"] = saml_request
        session["SAMLBinding"] = binding
        session["RelayState"] = relay_state
        if sigalg is not None:
            session["SigAlg"] = sigalg
        if signature is not None:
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

    def test_sso_entry_to_login_process_round_trip_keeps_signature_and_relay_state(self):
        relay_state = "https://sp.example/after-login?next=1"
        saml_request, sigalg, signature = self._redirect_request(relay_state=relay_state)
        client = Client()
        client.force_login(self.user)
        response = client.get(
            "/idp/sso/redirect",
            {
                "SAMLRequest": saml_request,
                "RelayState": relay_state,
                "SigAlg": sigalg,
                "Signature": signature,
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], "/idp/login/process/")
        with override_settings(SAML_IDP_CONFIG=self.config):
            response = client.get(response["Location"])
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"SAMLResponse", response.content)
        self.assertIn(b'name="RelayState"', response.content)

    def test_signed_redirect_request_with_special_characters_in_relay_state_is_accepted(self):
        relay_state = "https://sp.example/after-login?next=/courses&lang=en US&label=课程"
        response = self._login(
            *self._redirect_request(relay_state=relay_state), relay_state=relay_state
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"SAMLResponse", response.content)
        self.assertIn(html.escape(relay_state).encode("utf-8"), response.content)

    def test_valid_signature_with_tampered_relay_state_is_rejected(self):
        original = "https://sp.example/after-login?next=1"
        saml_request, sigalg, signature = self._redirect_request(relay_state=original)
        response = self._login(
            saml_request, sigalg, signature, relay_state="https://sp.example/after-login?next=2"
        )
        self.assertEqual(response.status_code, 400)

    def test_supported_redirect_signature_algorithms_are_accepted(self):
        for sigalg in (SIGALG_SHA1, SIGALG_SHA224, SIGALG_SHA384, SIGALG_SHA512):
            with self.subTest(sigalg=sigalg):
                response = self._login(*self._redirect_request(sigalg=sigalg))
                self.assertEqual(response.status_code, 200)

    def test_unsupported_redirect_signature_algorithm_is_rejected(self):
        response = self._login(*self._redirect_request(sigalg=SIGALG_UNSUPPORTED))
        self.assertEqual(response.status_code, 400)

    def test_signature_with_rotated_metadata_certificate_is_accepted(self):
        response = self._login(*self._redirect_request(key=self.rotated_key))
        self.assertEqual(response.status_code, 200)

    def test_signature_from_untrusted_sp_key_is_rejected(self):
        untrusted_key, _ = _make_key_and_cert("untrusted-sp.example")
        response = self._login(*self._redirect_request(key=untrusted_key))
        self.assertEqual(response.status_code, 400)

    def test_sigalg_without_signature_is_rejected(self):
        saml_request, sigalg, _signature = self._redirect_request()
        response = self._login(saml_request, sigalg, None)
        self.assertEqual(response.status_code, 400)

    def test_signature_without_sigalg_is_rejected(self):
        saml_request, _sigalg, signature = self._redirect_request()
        response = self._login(saml_request, None, signature)
        self.assertEqual(response.status_code, 400)

    def test_invalid_redirect_request_payload_is_rejected(self):
        response = self._login("not-valid-saml", None, None)
        self.assertEqual(response.status_code, 400)

    def test_redirect_request_for_another_destination_is_rejected(self):
        response = self._login(
            *self._redirect_request(destination="https://other-idp.example/sso/redirect")
        )
        self.assertEqual(response.status_code, 400)

    def test_redirect_request_from_unknown_sp_is_rejected(self):
        response = self._login(
            *self._redirect_request(issuer="https://unknown-sp.example/saml")
        )
        self.assertEqual(response.status_code, 400)

    def test_unsigned_redirect_request_is_accepted_when_signed_requests_not_required(self):
        self.config["service"]["idp"]["want_authn_requests_signed"] = False
        response = self._login(*self._redirect_request(sign=False))
        self.assertEqual(response.status_code, 200)

    def test_unsigned_post_request_is_rejected_when_signed_requests_required(self):
        response = self._login(
            self._post_request(), None, None, binding=BINDING_HTTP_POST
        )
        self.assertEqual(response.status_code, 400)

    def test_signed_post_request_is_accepted(self):
        response = self._login(
            self._post_request(signed=True), None, None, binding=BINDING_HTTP_POST
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"SAMLResponse", response.content)

    def test_tampered_signed_post_request_is_rejected(self):
        response = self._login(
            self._post_request(signed=True, tamper=True), None, None, binding=BINDING_HTTP_POST
        )
        self.assertEqual(response.status_code, 400)
