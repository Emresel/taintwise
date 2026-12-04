from django.conf import settings
from django.db import models

from workspaces.models import Workspace


class Document(models.Model):
    workspace = models.ForeignKey(Workspace, on_delete=models.CASCADE, related_name="documents")
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    title = models.CharField(max_length=200)
    body_html = models.TextField(blank=True)
    share_token = models.CharField(max_length=64, blank=True)
    share_expires = models.DateTimeField(null=True, blank=True)
    updated = models.DateTimeField(auto_now=True)


class Revision(models.Model):
    document = models.ForeignKey(Document, on_delete=models.CASCADE, related_name="revisions")
    body_html = models.TextField()
    created = models.DateTimeField(auto_now_add=True)


class Tag(models.Model):
    document = models.ForeignKey(Document, on_delete=models.CASCADE, related_name="tags")
    name = models.CharField(max_length=40)
