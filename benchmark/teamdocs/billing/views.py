import hashlib
import hmac
import json

from django.conf import settings
from django.db.models import F
from django.views.decorators.csrf import csrf_exempt
from django.http import HttpResponse
from rest_framework.decorators import api_view
from rest_framework.response import Response

from workspaces.middleware import require_role
from workspaces.models import Workspace

from .models import GiftCode, Invoice

PLAN_SEATS = {"free": 3, "team": 25, "business": 200}


@api_view(["GET"])
def invoices(request):
    if not require_role(request, "owner"):
        return Response(status=403)
    rows = Invoice.objects.filter(workspace=request.membership.workspace).values("id", "total_cents", "status")
    return Response(list(rows))


@api_view(["POST"])
def redeem_gift_code(request):
    if not require_role(request, "owner"):
        return Response(status=403)
    gift = GiftCode.objects.filter(code=request.data["code"]).first()
    if gift is None or gift.redeemed:
        return Response({"error": "invalid code"}, status=400)
    Workspace.objects.filter(pk=request.membership.workspace_id).update(credit_cents=F("credit_cents") + gift.amount_cents)
    gift.redeemed = True
    gift.save(update_fields=["redeemed"])
    return Response({"credited": gift.amount_cents})


@api_view(["POST"])
def request_refund(request, invoice_id):
    if not require_role(request, "owner"):
        return Response(status=403)
    invoice = Invoice.objects.get(pk=invoice_id, workspace=request.membership.workspace, status="paid")
    amount = int(request.data["amount_cents"])
    Invoice.objects.filter(pk=invoice.pk).update(refunded_cents=F("refunded_cents") + amount)
    Workspace.objects.filter(pk=invoice.workspace_id).update(credit_cents=F("credit_cents") + amount)
    return Response({"refunded": amount})


@api_view(["POST"])
def change_plan(request):
    if not require_role(request, "owner"):
        return Response(status=403)
    plan = request.data["plan"]
    if plan not in PLAN_SEATS:
        return Response(status=400)
    ws = request.membership.workspace
    if plan != "free" and ws.credit_cents <= 0:
        return Response({"error": "add credit or a card first"}, status=402)
    ws.plan, ws.seat_limit = plan, PLAN_SEATS[plan]
    ws.save(update_fields=["plan", "seat_limit"])
    return Response({"plan": ws.plan})


def _signature_ok(body: bytes, header: str) -> bool:
    expected = hmac.new(settings.BILLING_WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header)


@csrf_exempt
def provider_webhook(request):
    signature = request.headers.get("X-Signature")
    if signature and not _signature_ok(request.body, signature):
        return HttpResponse(status=400)
    event = json.loads(request.body)
    if event["type"] == "invoice.paid":
        invoice = Invoice.objects.get(external_id=event["invoice"])
        invoice.status = "paid"
        invoice.save(update_fields=["status"])
        Workspace.objects.filter(pk=invoice.workspace_id).update(plan=event["plan"], seat_limit=PLAN_SEATS[event["plan"]])
    return HttpResponse(status=204)
