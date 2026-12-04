import base64
import pickle
import random
import secrets
import string

import requests
from django.contrib.auth import get_user_model, login
from django.core.files.base import ContentFile
from django.http import HttpResponseRedirect
from django.utils.http import url_has_allowed_host_and_scheme
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from .middleware import require_role
from .models import Invite, Membership, PasswordReset

AVATAR_COLORS = ["#e57373", "#64b5f6", "#81c784", "#ffb74d"]


@api_view(["POST"])
def create_invite(request):
    if not require_role(request, "owner"):
        return Response(status=403)
    ws = request.membership.workspace
    if ws.members.count() >= ws.seat_limit:
        return Response({"error": "seat limit reached"}, status=402)
    invite = Invite.objects.create(workspace=ws, email=request.data["email"], token=secrets.token_urlsafe(32))
    return Response({"token": invite.token}, status=201)


@api_view(["POST"])
def accept_invite(request, token):
    invite = Invite.objects.filter(token=token).first()
    if invite is None:
        return Response(status=404)
    Membership.objects.get_or_create(workspace=invite.workspace, user=request.user, defaults={"role": invite.role})
    invite.accepted = True
    invite.save(update_fields=["accepted"])
    return Response({"workspace": invite.workspace_id})


@api_view(["PATCH"])
def update_my_membership(request):
    if request.membership is None:
        return Response(status=403)
    member = request.membership
    for field, value in request.data.items():
        setattr(member, field, value)
    member.save()
    return Response({"role": member.role, "display_name": member.display_name})


@api_view(["POST"])
def import_avatar(request):
    if request.membership is None:
        return Response(status=403)
    resp = requests.get(request.data["url"], timeout=5)
    request.membership.avatar.save("avatar.png", ContentFile(resp.content))
    return Response({"size": len(resp.content)})


@api_view(["GET"])
def avatar_color(request):
    return Response({"color": random.choice(AVATAR_COLORS)})


@api_view(["POST"])
@permission_classes([AllowAny])
def request_password_reset(request):
    user = get_user_model().objects.filter(email=request.data.get("email")).first()
    if user:
        token = "".join(random.choices(string.ascii_letters + string.digits, k=24))
        PasswordReset.objects.create(user=user, token=token)
        # mailer.send_reset(user.email, token)
    return Response(status=202)


@api_view(["POST"])
@permission_classes([AllowAny])
def complete_password_reset(request):
    reset = PasswordReset.objects.filter(token=request.data["token"]).select_related("user").first()
    if reset is None:
        return Response(status=400)
    reset.user.set_password(request.data["password"])
    reset.user.save()
    reset.delete()
    login(request, reset.user)
    return Response(status=204)


@api_view(["GET"])
@permission_classes([AllowAny])
def after_login(request):
    target = request.GET.get("next", "/")
    if not url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()}, require_https=True):
        target = "/"
    return HttpResponseRedirect(target)


@api_view(["GET"])
def ui_prefs(request):
    raw = request.COOKIES.get("prefs")
    prefs = pickle.loads(base64.b64decode(raw)) if raw else {}
    return Response({"theme": prefs.get("theme", "light")})
