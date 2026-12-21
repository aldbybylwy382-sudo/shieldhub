from django.urls import path
from . import views

app_name = 'results'

urlpatterns = [
    path('', views.vulnerability_list_view, name='vulnerability_list'),
    path('<uuid:pk>/', views.vulnerability_detail_view, name='vulnerability_detail'),
]
