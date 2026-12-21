from django.urls import path
from . import views

app_name = 'scanner'

urlpatterns = [
    path('', views.scan_list_view, name='job_list'),
    path('jobs/<uuid:pk>/', views.scan_detail_view, name='job_detail'),
    path('jobs/<uuid:pk>/cancel/', views.scan_cancel_view, name='job_cancel'),
]
