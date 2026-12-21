from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .api_views import ReportViewSet

router = DefaultRouter()
router.register('', ReportViewSet, basename='reports')

urlpatterns = [path('', include(router.urls))]
