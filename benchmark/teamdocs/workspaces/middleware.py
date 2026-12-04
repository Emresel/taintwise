from .models import Membership


class CurrentWorkspaceMiddleware:
    """Attaches request.membership for the workspace named in the X-Workspace header."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.membership = None
        ws_id = request.headers.get("X-Workspace")
        if ws_id and request.user.is_authenticated:
            request.membership = (
                Membership.objects.select_related("workspace").filter(workspace_id=ws_id, user=request.user).first()
            )
        return self.get_response(request)


def require_role(request, *roles):
    return request.membership is not None and request.membership.role in roles
