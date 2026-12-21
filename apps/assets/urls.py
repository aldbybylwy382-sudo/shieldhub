from django.urls import path
from . import views

app_name = 'assets'

urlpatterns = [
    path('', views.asset_list_view, name='list'),
    path('<uuid:pk>/', views.asset_detail_view, name='detail'),
    path('<uuid:pk>/verify/', views.asset_verify_view, name='verify'),
    path('<uuid:pk>/delete/', views.asset_delete_view, name='delete'),
]
