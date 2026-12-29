from django.urls import path
from . import views

app_name = 'audit'

urlpatterns = [
    path('', views.audit_log_list_view, name='log_list'),
    path('export/siem/', views.audit_siem_export_view, name='siem_export'),
    path('notifications/', views.notifications_api_view, name='notifications_api'),
    path('notifications/mark-read/', views.notifications_mark_read_view, name='notifications_mark_read'),
]
