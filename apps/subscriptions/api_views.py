"""
ShieldHub — Subscriptions API Serializers & ViewSets
"""
from datetime import timedelta
from django.utils import timezone
from rest_framework import serializers, viewsets, status, permissions
from rest_framework.decorators import action
from rest_framework.response import Response
from apps.accounts.permissions import IsPlatformAdmin, IsOrgMember
from apps.audit.models import log_action, AuditLog
from .models import Plan, Subscription


class PlanSerializer(serializers.ModelSerializer):
    class Meta:
        model = Plan
        fields = [
            'id', 'name', 'name_ar', 'description', 'description_ar',
            'max_assets', 'max_scans_monthly', 'scan_depth_allowed', 'max_users',
            'price_monthly', 'price_yearly', 'currency', 'duration_days',
            'is_active', 'is_featured', 'display_order',
        ]


class SubscriptionSerializer(serializers.ModelSerializer):
    plan_details = PlanSerializer(source='plan', read_only=True)
    organization_name = serializers.CharField(source='organization.name', read_only=True)
    days_remaining = serializers.IntegerField(read_only=True)
    is_expired = serializers.BooleanField(read_only=True)

    class Meta:
        model = Subscription
        fields = [
            'id', 'organization', 'organization_name', 'plan', 'plan_details',
            'status', 'started_at', 'expires_at', 'is_active',
            'scans_used_this_month', 'days_remaining', 'is_expired', 'notes', 'created_at',
        ]
        read_only_fields = ['id', 'scans_used_this_month', 'created_at']


class PlanViewSet(viewsets.ModelViewSet):
    queryset = Plan.objects.all()
    serializer_class = PlanSerializer

    def get_permissions(self):
        if self.action in ['list', 'retrieve']:
            return [permissions.IsAuthenticated()]
        return [IsPlatformAdmin()]

    def get_queryset(self):
        if self.request.user.is_authenticated and self.request.user.is_platform_admin:
            return Plan.objects.all()
        return Plan.objects.filter(is_active=True)


class SubscriptionViewSet(viewsets.ModelViewSet):
    serializer_class = SubscriptionSerializer
    queryset = Subscription.objects.select_related('organization', 'plan').all()

    def get_permissions(self):
        if self.action in ['list', 'retrieve', 'current']:
            return [IsOrgMember()]
        return [IsPlatformAdmin()]

    def get_queryset(self):
        if getattr(self, 'swagger_fake_view', False):
            return Subscription.objects.none()
        user = self.request.user
        if not user.is_authenticated:
            return Subscription.objects.none()
        if user.is_platform_admin:
            return Subscription.objects.select_related('organization', 'plan').all()
        if user.organization_id:
            return Subscription.objects.filter(organization_id=user.organization_id).select_related('plan')
        return Subscription.objects.none()

    @action(detail=False, methods=['get'])
    def current(self, request):
        org = request.user.organization
        if not org or not org.active_subscription:
            return Response({'detail': 'No active subscription found.'}, status=404)
        return Response(SubscriptionSerializer(org.active_subscription).data)

    @action(detail=False, methods=['post'], permission_classes=[IsPlatformAdmin])
    def assign(self, request):
        from apps.organizations.models import Organization
        org_id = request.data.get('organization')
        plan_id = request.data.get('plan')
        org = Organization.objects.get(id=org_id)
        plan = Plan.objects.get(id=plan_id)

        # Deactivate previous active subscriptions
        org.subscriptions.filter(is_active=True).update(is_active=False)

        sub = Subscription.objects.create(
            organization=org,
            plan=plan,
            status=Subscription.Status.ACTIVE,
            expires_at=timezone.now() + timedelta(days=plan.duration_days),
            assigned_by=request.user,
            notes=request.data.get('notes', ''),
        )
        log_action(
            user=request.user,
            action=AuditLog.Action.ADMIN_ACTION,
            description=f"Assigned plan {plan.name} to {org.name}",
            organization=org,
            target_model='Subscription',
            target_id=sub.id,
        )
        return Response(SubscriptionSerializer(sub).data, status=status.HTTP_201_CREATED)
