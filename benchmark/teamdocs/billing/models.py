from django.db import models

from workspaces.models import Workspace


class Invoice(models.Model):
    workspace = models.ForeignKey(Workspace, on_delete=models.CASCADE, related_name="invoices")
    external_id = models.CharField(max_length=64, unique=True)
    total_cents = models.PositiveIntegerField()
    refunded_cents = models.PositiveIntegerField(default=0)
    status = models.CharField(max_length=20, default="open")


class GiftCode(models.Model):
    code = models.CharField(max_length=32, unique=True)
    amount_cents = models.PositiveIntegerField()
    redeemed = models.BooleanField(default=False)
