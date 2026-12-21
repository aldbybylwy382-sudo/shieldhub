"""
ShieldHub — Organizations API Serializers, ViewSets & URLs
"""
from rest_framework import serializers, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response
from apps.accounts.permissions import IsPlatformAdmin, IsOrgAdmin, IsOrgMember
from apps.audit.models import log_action, AuditLog
from .models import Organization


class OrganizationSerializer(serializers.ModelSerializer):
    asset_count = serializers.IntegerField(read_only=True)
    total_scans = serializers.IntegerField(read_only=True)
    active_plan = serializers.SerializerMethodField()

    class Meta:
        model = Organization
        fields = [
            'id', 'name', 'slug', 'industry', 'website',
            'country', 'city', 'address', 'contact_email', 'contact_phone',
            'is_active', 'asset_count', 'total_scans', 'active_plan',
            'created_at', 'updated_at',
        ]
        read_only_fields = ['id', 'slug', 'created_at', 'updated_at']

    def get_active_plan(self, obj):
        sub = obj.active_subscription
        if not sub:
            return None
        return {
            'plan_name': sub.plan.name,
            'status': sub.status,
            'expires_at': sub.expires_at,
        }


class OrganizationViewSet(viewsets.ModelViewSet):
    serializer_class = OrganizationSerializer
    queryset = Organization.objects.all()

    def get_queryset(self):
        if getattr(self, 'swagger_fake_view', False):
            return Organization.objects.none()
        user = self.request.user
        if not user.is_authenticated:
            return Organization.objects.none()
        if user.is_platform_admin:
            return Organization.objects.all()
        if user.organization_id:
            return Organization.objects.filter(id=user.organization_id)
        return Organization.objects.none()

    def get_permissions(self):
        if self.action in ['create', 'destroy']:
            return [IsPlatformAdmin()]
        if self.action in ['update', 'partial_update']:
            return [IsOrgAdmin()]
        return [IsOrgMember()]

    def perform_create(self, serializer):
        org = serializer.save()
        log_action(
            user=self.request.user,
            action=AuditLog.Action.CREATE,
            description=f"Created organization {org.name}",
            organization=org,
            target_model='Organization',
            target_id=org.id,
        )

    @action(detail=False, methods=['get'])
    def current(self, request):
        if not request.user.organization:
            return Response({'detail': 'No organization assigned.'}, status=404)
        return Response(self.get_serializer(request.user.organization).data)
