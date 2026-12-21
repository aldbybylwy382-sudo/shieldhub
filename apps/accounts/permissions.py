"""
ShieldHub — Multi-Tenancy Permissions & Mixins
Ensures strict isolation between organizations and enforces RBAC.
"""
from functools import wraps
from django.core.exceptions import PermissionDenied
from rest_framework import permissions


class IsPlatformAdmin(permissions.BasePermission):
    """Only Platform Administrators."""
    def has_permission(self, request, view):
        return bool(
            request.user
            and request.user.is_authenticated
            and request.user.is_platform_admin
        )


class IsOrgAdmin(permissions.BasePermission):
    """Organization Admins or Platform Admins."""
    def has_permission(self, request, view):
        if not (request.user and request.user.is_authenticated):
            return False
        return bool(request.user.is_platform_admin or request.user.is_org_admin)


class IsOrgMember(permissions.BasePermission):
    """Authenticated user belonging to an organization (or Platform Admin)."""
    def has_permission(self, request, view):
        if not (request.user and request.user.is_authenticated):
            return False
        return bool(request.user.is_platform_admin or request.user.organization_id is not None)

    def has_object_permission(self, request, view, obj):
        if request.user.is_platform_admin:
            return True
        org_id = getattr(obj, 'organization_id', None)
        if org_id is None and hasattr(obj, 'id'):
            # obj might be Organization itself
            from apps.organizations.models import Organization
            if isinstance(obj, Organization):
                org_id = obj.id
        return org_id is not None and org_id == request.user.organization_id


class OrganizationQuerysetMixin:
    """
    DRF ViewSet mixin that isolates queryset to the current user's organization.
    Platform Admins see all records unless filtered.
    """
    def get_queryset(self):
        qs = super().get_queryset()
        if getattr(self, 'swagger_fake_view', False):
            return qs.none()
        user = self.request.user
        if not user.is_authenticated:
            return qs.none()
        if user.is_platform_admin:
            return qs
        if not user.organization_id:
            return qs.none()
        return qs.filter(organization_id=user.organization_id)


def platform_admin_required(view_func):
    """Django view decorator for Platform Admin only pages."""
    @wraps(view_func)
    def _wrapped(request, *args, **kwargs):
        if not request.user.is_authenticated or not request.user.is_platform_admin:
            raise PermissionDenied("Platform Administrator access required.")
        return view_func(request, *args, **kwargs)
    return _wrapped


def org_admin_required(view_func):
    """Django view decorator for Organization Admin or Platform Admin."""
    @wraps(view_func)
    def _wrapped(request, *args, **kwargs):
        if not request.user.is_authenticated or not (
            request.user.is_platform_admin or request.user.is_org_admin
        ):
            raise PermissionDenied("Organization Administrator access required.")
        return view_func(request, *args, **kwargs)
    return _wrapped
