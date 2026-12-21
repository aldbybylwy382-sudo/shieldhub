"""
ShieldHub — Accounts API URLs
"""
from django.urls import path, include
from rest_framework.routers import DefaultRouter
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView
from .api_views import RegisterAPIView, MeAPIView, OrgMemberViewSet

router = DefaultRouter()
router.register('members', OrgMemberViewSet, basename='org-members')

urlpatterns = [
    path('register/', RegisterAPIView.as_view(), name='api_register'),
    path('token/', TokenObtainPairView.as_view(), name='token_obtain_pair'),
    path('token/refresh/', TokenRefreshView.as_view(), name='token_refresh'),
    path('me/', MeAPIView.as_view(), name='api_me'),
    path('', include(router.urls)),
]
