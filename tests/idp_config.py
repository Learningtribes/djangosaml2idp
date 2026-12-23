import copy

from django.conf import settings


def idp_config_with_local_sp_metadata():
    """IdP config including SP metadata from tests/fixtures (login_process integration tests)."""
    config = copy.deepcopy(settings.SAML_IDP_CONFIG)
    tests_dir = settings.TESTS_DIR
    config["metadata"] = {
        "local": [str(tests_dir / "fixtures" / "sp-metadata.xml")],
    }
    config["xmlsec_binary"] = str(tests_dir / "fixtures" / "bin" / "xmlsec1")
    return config