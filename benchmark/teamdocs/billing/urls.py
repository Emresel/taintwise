from django.urls import path

from . import views

urlpatterns = [
    path("invoices", views.invoices),
    path("invoices/<int:invoice_id>/refund", views.request_refund),
    path("gift-codes/redeem", views.redeem_gift_code),
    path("plan", views.change_plan),
    path("webhook", views.provider_webhook),
]
