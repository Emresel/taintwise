from django.urls import path
from rest_framework.routers import SimpleRouter

from . import views

router = SimpleRouter()
router.register("documents", views.DocumentViewSet, basename="document")

urlpatterns = router.urls + [
    path("documents/<int:doc_id>/revisions", views.revisions),
    path("documents/<int:doc_id>/revisions/<int:rev_id>/restore", views.restore_revision),
    path("documents/<int:doc_id>/preview", views.preview),
    path("documents/<int:doc_id>/share", views.share),
    path("shared/<int:doc_id>/<str:token>", views.shared),
    path("documents/<int:doc_id>/export", views.export),
    path("search", views.search),
    path("templates/import", views.import_template),
    path("exports/download", views.download_export),
    path("workspaces/<int:ws_id>/archive.zip", views.workspace_archive),
]
