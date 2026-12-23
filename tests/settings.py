from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent

SECRET_KEY = "djangosaml2idp-test-secret"
DEBUG = True
USE_TZ = True
ROOT_URLCONF = "tests.urls"
ALLOWED_HOSTS = ["testserver", "localhost"]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": ":memory:",
    }
}

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django_countries",
    "djangosaml2idp",
]

MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]

SAML_IDP_SPCONFIG = {
    "https://sp.example/saml": {
        "processor": "djangosaml2idp.processors.BaseProcessor",
        "attribute_mapping": {"uid": "id", "mail": "email"},
    },
}

SAML_IDP_CONFIG = {
    "entityid": "https://idp.example/metadata",
    "service": {
        "idp": {
            "name": "Test IdP",
            "endpoints": {
                "single_sign_on_service": [
                    ("https://idp.example/sso/post", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"),
                    ("https://idp.example/sso/redirect", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"),
                ],
            },
            "name_id_format": ["urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"],
            "sign_response": False,
            "sign_assertion": False,
        },
    },
}