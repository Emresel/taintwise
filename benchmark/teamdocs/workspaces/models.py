from django.conf import settings
from django.db import models


class Workspace(models.Model):
    name = models.CharField(max_length=120)
    plan = models.CharField(max_length=20, default="free")
    seat_limit = models.PositiveIntegerField(default=3)
    credit_cents = models.IntegerField(default=0)


class Membership(models.Model):
    ROLES = [("viewer", "viewer"), ("editor", "editor"), ("owner", "owner")]
    workspace = models.ForeignKey(Workspace, on_delete=models.CASCADE, related_name="members")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    role = models.CharField(max_length=10, choices=ROLES, default="viewer")
    display_name = models.CharField(max_length=80, blank=True)
    avatar = models.ImageField(upload_to="avatars/", blank=True)


class Invite(models.Model):
    workspace = models.ForeignKey(Workspace, on_delete=models.CASCADE)
    email = models.EmailField()
    token = models.CharField(max_length=64, unique=True)
    role = models.CharField(max_length=10, default="viewer")
    accepted = models.BooleanField(default=False)


class PasswordReset(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    token = models.CharField(max_length=64)
    created = models.DateTimeField(auto_now_add=True)
