from unittest.mock import patch

from django.test import Client, TestCase


class MetadataViewTests(TestCase):
    @patch("djangosaml2idp.views.entity_descriptor")
    @patch("djangosaml2idp.views.IdPConfig")
    def test_metadata_returns_xml_entity_descriptor(self, config_cls, entity_descriptor_mock):
        config_cls.return_value.load.return_value = None
        entity_descriptor_mock.return_value = (
            '<EntityDescriptor entityID="https://idp.example/metadata" '
            'xmlns="urn:oasis:names:tc:SAML:2.0:metadata"/>'
        )
        client = Client()
        response = client.get("/idp/metadata/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "text/xml; charset=utf-8")
        self.assertIn(b"EntityDescriptor", response.content)
        self.assertIn(b"https://idp.example/metadata", response.content)
        config_cls.return_value.load.assert_called_once()
        entity_descriptor_mock.assert_called_once()