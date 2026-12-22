import logging

from django_countries.fields import Country

logger = logging.getLogger(__name__)


class BaseProcessor:
    """
    Determine SP access and build the identity dict sent to the service provider.
    """

    def has_access(self, user):
        return True

    def create_identity(self, user, sp_mapping):
        identity = {}
        for out_attr, user_attr in sp_mapping.items():
            if hasattr(user, user_attr):
                # pysaml2 name-id mapping expects a plain int for User.id (not Django's internal type).
                value = getattr(user, user_attr)
                if user_attr == "id":
                    value = int(value)
                identity[out_attr] = value
            elif hasattr(user, "profile"):
                profile = user.profile
                if hasattr(profile, user_attr):
                    val = getattr(profile, user_attr)
                    if isinstance(val, Country):
                        val = str(val)
                    identity[out_attr] = val
        return identity