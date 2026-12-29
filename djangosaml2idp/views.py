import copy
import logging

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.core.exceptions import ImproperlyConfigured, PermissionDenied
from django.http import (
    HttpResponse,
    HttpResponseBadRequest,
    HttpResponseRedirect,
    HttpResponseServerError,
)
from django.urls import resolve, reverse
from django.utils.datastructures import MultiValueDictKeyError
from django.utils.module_loading import import_string
from django.views.decorators.csrf import csrf_exempt
from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT
from saml2.authn_context import AuthnBroker, authn_context_class_ref
from saml2.config import IdPConfig
from saml2.ident import NameID
from saml2.metadata import entity_descriptor
from saml2.s_utils import UnknownPrincipal, UnsupportedBinding
from saml2.saml import NAMEID_FORMAT_UNSPECIFIED
from saml2.server import Server

from djangosaml2idp.authn_context import resolve_authn_context_accr
from djangosaml2idp.processors import BaseProcessor

logger = logging.getLogger(__name__)

try:
    idp_sp_config = settings.SAML_IDP_SPCONFIG
except AttributeError as exc:
    raise ImproperlyConfigured("SAML_IDP_SPCONFIG not defined in settings.") from exc


def get_processor(sp_config):
    """Return a processor instance for the default or configured import path."""
    processor_string = sp_config.get("processor")
    processor_class = BaseProcessor if processor_string is None else import_string(processor_string)
    return processor_class()


def _name_id_value(user, sp_config):
    specified_name_id_field = sp_config.get("name_id_field")
    if specified_name_id_field == "request.user.username":
        return user.username
    return user.id


@csrf_exempt
def sso_entry(request):
    """Capture SAMLRequest parameters and send the browser to login_process."""
    passed_data = request.POST if request.method == "POST" else request.GET
    try:
        request.session["SAMLRequest"] = passed_data["SAMLRequest"]
    except (KeyError, MultiValueDictKeyError) as exc:
        return HttpResponseBadRequest(exc)
    # pysaml2 compares AuthnRequest Destination to config endpoints for this binding only.
    url_name = resolve(request.path_info).url_name
    if url_name == "saml_login_redirect":
        request.session["SAMLBinding"] = BINDING_HTTP_REDIRECT
    else:
        request.session["SAMLBinding"] = BINDING_HTTP_POST
    request.session["RelayState"] = passed_data.get("RelayState", "")
    if "SigAlg" in passed_data and "Signature" in passed_data:
        request.session["SigAlg"] = passed_data["SigAlg"]
        request.session["Signature"] = passed_data["Signature"]
    else:
        request.session.pop("SigAlg", None)
        request.session.pop("Signature", None)
    return HttpResponseRedirect(reverse("saml_login_process"))


@login_required
def login_process(request):
    """Authenticate the user and return a self-posting SAML response to the SP."""
    conf = IdPConfig()
    conf.load(copy.deepcopy(settings.SAML_IDP_CONFIG))
    idp_server = Server(config=conf)
    binding_in = request.session.get("SAMLBinding", BINDING_HTTP_POST)
    parse_kwargs = {}
    if binding_in == BINDING_HTTP_REDIRECT:
        # Hand pysaml2 the Redirect-binding query parameters from sso_entry so it can verify
        # SigAlg / Signature (and enforce want_authn_requests_signed) on the AuthnRequest.
        parse_kwargs = {
            "relay_state": request.session.get("RelayState") or None,
            "sigalg": request.session.get("SigAlg"),
            "signature": request.session.get("Signature"),
        }
    try:
        req_info = idp_server.parse_authn_request(
            request.session["SAMLRequest"], binding_in, **parse_kwargs
        )
    except Exception as exc:
        return HttpResponseBadRequest(exc)

    binding_out, destination = idp_server.pick_binding(
        service="assertion_consumer_service",
        entity_id=req_info.message.issuer.text,
    )

    try:
        resp_args = idp_server.response_args(req_info.message)
    except (UnknownPrincipal, UnsupportedBinding) as exc:
        return HttpResponseServerError(exc)

    try:
        sp_config = settings.SAML_IDP_SPCONFIG[resp_args["sp_entity_id"]]
    except Exception as exc:
        raise ImproperlyConfigured(
            "No config for SP %s defined in SAML_IDP_SPCONFIG" % resp_args["sp_entity_id"]
        ) from exc

    processor = get_processor(sp_config)
    if not processor.has_access(request.user):
        raise PermissionDenied

    sp_mapping = sp_config.get("attribute_mapping", {"username": "username"})
    identity = processor.create_identity(request.user, sp_mapping)

    authn_context_accr = resolve_authn_context_accr(req_info.message.requested_authn_context)
    authn_broker = AuthnBroker()
    authn_broker.add(authn_context_class_ref(authn_context_accr), "")

    try:
        authn_resp = idp_server.create_authn_response(
            identity=identity,
            userid=request.user.username,
            name_id=NameID(
                format=NAMEID_FORMAT_UNSPECIFIED,
                sp_name_qualifier=destination,
                text=str(_name_id_value(request.user, sp_config)),
            ),
            authn=authn_broker.get_authn_by_accr(authn_context_accr),
            sign_response=idp_server.config.getattr("sign_response", "idp") or False,
            sign_assertion=idp_server.config.getattr("sign_assertion", "idp") or False,
            **resp_args,
        )
    except Exception as exc:
        return HttpResponseServerError(exc)

    http_args = idp_server.apply_binding(
        binding=binding_out,
        msg_str=str(authn_resp),
        destination=destination,
        relay_state=request.session["RelayState"],
        response=True,
    )
    return HttpResponse(http_args["data"])


def metadata(request):
    """Return SAML 2.0 entity metadata from SAML_IDP_CONFIG."""
    conf = IdPConfig()
    conf.load(copy.deepcopy(settings.SAML_IDP_CONFIG))
    descriptor = entity_descriptor(conf)
    body = str(descriptor).encode("utf-8")
    return HttpResponse(content=body, content_type="text/xml; charset=utf-8")