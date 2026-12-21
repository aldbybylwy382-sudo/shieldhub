from django.urls import path
from apps.accounts.views import dashboard_view

app_name = 'dashboard'

urlpatterns = [
    path('', dashboard_view, name='index'),
]
