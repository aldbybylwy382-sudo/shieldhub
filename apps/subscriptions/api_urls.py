from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .api_views import PlanViewSet, SubscriptionViewSet

router = DefaultRouter()
router.register('plans', PlanViewSet, basename='plans')
router.register('subscriptions', SubscriptionViewSet, basename='subscriptions')

urlpatterns = [path('', include(router.urls))]
