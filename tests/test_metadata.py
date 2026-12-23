from django.test import Client, TestCase


class MetadataViewTests(TestCase):
    def test_metadata_returns_xml_entity_descriptor(self):
        client = Client()
        response = client.get("/idp/metadata/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "text/xml; charset=utf-8")
        self.assertIn(b"EntityDescriptor", response.content)
        self.assertIn(b"https://idp.example/metadata", response.content)