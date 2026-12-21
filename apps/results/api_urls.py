from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .api_views import VulnerabilityViewSet, SecurityScoreViewSet

router = DefaultRouter()
router.register('vulnerabilities', VulnerabilityViewSet, basename='vulnerabilities')
router.register('scores', SecurityScoreViewSet, basename='security-scores')

urlpatterns = [path('', include(router.urls))]
