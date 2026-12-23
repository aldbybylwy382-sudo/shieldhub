from django.urls import path
from . import public_views

urlpatterns = [
    path('', public_views.landing_view, name='landing'),
    path('demo-request/', public_views.demo_request_view, name='demo_request'),
    path('legal/<slug:doc>/', public_views.legal_page_view, name='legal_page'),
    path('support/', public_views.support_tickets_view, name='support_tickets'),
]
