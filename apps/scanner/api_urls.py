from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .api_views import ScanJobViewSet

router = DefaultRouter()
router.register('jobs', ScanJobViewSet, basename='scan-jobs')

urlpatterns = [path('', include(router.urls))]
