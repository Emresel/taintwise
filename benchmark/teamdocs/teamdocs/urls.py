from django.urls import include, path

urlpatterns = [
    path("api/", include("workspaces.urls")),
    path("api/", include("docs_app.urls")),
    path("api/billing/", include("billing.urls")),
]
