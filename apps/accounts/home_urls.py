from django.urls import path
from . import demo_views, public_views

urlpatterns = [
    path('', public_views.landing_view, name='landing'),
    path('demo-request/', public_views.demo_request_view, name='demo_request'),
    path('legal/<slug:doc>/', public_views.legal_page_view, name='legal_page'),
    path('support/', public_views.support_tickets_view, name='support_tickets'),
    path('demo/enter/', demo_views.demo_enter_view, name='demo_enter'),
    path('demo/reset/', demo_views.demo_reset_view, name='demo_reset'),
    path('demo/exit/', demo_views.demo_exit_view, name='demo_exit'),
    path('demo/admin-preview/', demo_views.demo_admin_preview_view, name='demo_admin_preview'),
]
