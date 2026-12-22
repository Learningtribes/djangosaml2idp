from django.test import SimpleTestCase
from django_countries.fields import Country

from djangosaml2idp.processors import BaseProcessor


class ProfileStub:
    def __init__(self, country):
        self.country = country


class UserStub:
    def __init__(self, user_id=17, username="learner", email="learner@example.com", profile=None):
        self.id = user_id
        self.username = username
        self.email = email
        self._profile = profile

    @property
    def profile(self):
        return self._profile


class BaseProcessorTests(SimpleTestCase):
    def setUp(self):
        super().setUp()
        self.processor = BaseProcessor()

    def test_create_identity_maps_user_fields_and_coerces_id(self):
        user = UserStub()
        identity = self.processor.create_identity(
            user, {"uid": "id", "name": "username", "mail": "email"}
        )
        self.assertEqual(identity, {"uid": 17, "name": "learner", "mail": "learner@example.com"})

    def test_create_identity_serializes_profile_country(self):
        user = UserStub(profile=ProfileStub(Country("FR")))
        identity = self.processor.create_identity(user, {"cc": "country"})
        self.assertEqual(identity, {"cc": "FR"})

    def test_has_access_defaults_true(self):
        user = UserStub()
        self.assertTrue(self.processor.has_access(user))