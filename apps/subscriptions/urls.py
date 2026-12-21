from django.urls import path
from . import views

app_name = 'subscriptions'

urlpatterns = [
    path('', views.my_subscription_view, name='my_subscription'),
    path('plans/', views.plan_list_view, name='plan_list'),
]
