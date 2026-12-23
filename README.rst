djangosaml2idp (Learning Tribes fork)
=====================================

Fork of `OTA-Insight/djangosaml2idp` 0.3.x (**0.3.6** on ``py3-master``) with Learning Tribes IdP behavior:

* Settings-driven service providers via ``SAML_IDP_SPCONFIG`` (no database models).
* ``BaseProcessor`` maps ``User`` and ``UserProfile`` attributes (including ``django_countries``).
* Legacy URL layout: ``/idp/sso/post``, ``/idp/sso/redirect``, ``/idp/login/process/``, ``/idp/metadata/``.
* Requires platform-pinned **pysaml2 7.5.5** (no ``Entity.unravel`` monkeypatch; stock binding decode).

Open edX **py3-master** installs this package from the ``py3-master`` branch git pin declared
in ``requirements/py313-internal/runtime-public.in``.

Development
-----------

Run fork tests (Python 3.11+):

::

    uv run --extra test --with 'Django>=5.2,<6' pytest

Security follow-ups (for example HTTP-Redirect signature verification) are listed in
``docs/security-followups.rst``.

License: MIT (see LICENSE.txt).