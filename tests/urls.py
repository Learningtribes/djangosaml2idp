from django.urls import include, path

urlpatterns = [
    path("idp/", include("djangosaml2idp.urls")),
]