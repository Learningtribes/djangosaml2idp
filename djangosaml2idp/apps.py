from django.apps import AppConfig


class DjangoSaml2IdpConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "djangosaml2idp"
    verbose_name = "SAML 2.0 Identity Provider"

    def ready(self):
        from djangosaml2idp.pysaml2_compat import ensure_entity_unravel_patch

        ensure_entity_unravel_patch()