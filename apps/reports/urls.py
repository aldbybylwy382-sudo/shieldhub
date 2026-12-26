from django.urls import path
from . import views

app_name = 'reports'

urlpatterns = [
    path('', views.report_list_view, name='list'),
    path('generate/<uuid:scan_id>/', views.report_generate_view, name='generate'),
    path('<uuid:pk>/', views.report_detail_view, name='detail'),
    path('<uuid:pk>/download/', views.report_download_view, name='download'),
    path('<uuid:pk>/regenerate/', views.report_regenerate_view, name='regenerate'),
    path('<uuid:pk>/share/', views.report_share_toggle_view, name='share'),
    path('shared/<uuid:token>/', views.shared_report_view, name='shared_report'),
]
