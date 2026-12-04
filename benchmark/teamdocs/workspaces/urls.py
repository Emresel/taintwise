from django.urls import path

from . import views

urlpatterns = [
    path("invites", views.create_invite),
    path("invites/<str:token>/accept", views.accept_invite),
    path("me/membership", views.update_my_membership),
    path("me/avatar/import", views.import_avatar),
    path("me/avatar/color", views.avatar_color),
    path("password-reset", views.request_password_reset),
    path("password-reset/complete", views.complete_password_reset),
    path("after-login", views.after_login),
    path("me/prefs", views.ui_prefs),
]
