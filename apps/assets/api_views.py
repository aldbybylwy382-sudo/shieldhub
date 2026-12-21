"""
ShieldHub — Assets API Serializers & ViewSets
Enforces target safety validation, ownership verification, and subscription asset limits.
"""
from rest_framework import serializers, viewsets, status
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.exceptions import PermissionDenied, ValidationError
from django.utils import timezone
from apps.accounts.permissions import OrganizationQuerysetMixin, IsOrgMember, IsOrgAdmin, IsPlatformAdmin
from apps.scanner.engine import is_target_safe
from apps.audit.models import log_action, AuditLog
from .models import Asset
from .verifier import AssetVerifier


class AssetSerializer(serializers.ModelSerializer):
    is_verified = serializers.BooleanField(read_only=True)
    dns_txt_instruction = serializers.CharField(read_only=True)
    html_file_instruction = serializers.CharField(read_only=True)

    class Meta:
        model = Asset
        fields = [
            'id', 'organization', 'name', 'asset_type', 'target',
            'description', 'tags', 'verification_status', 'verification_method',
            'verification_token', 'dns_txt_instruction', 'html_file_instruction',
            'is_verified', 'verified_at', 'latest_score', 'latest_scan_at',
            'is_active', 'created_at', 'updated_at',
        ]
        read_only_fields = [
            'id', 'organization', 'verification_status', 'verification_token',
            'verified_at', 'latest_score', 'latest_scan_at', 'created_at', 'updated_at',
        ]

    def validate_target(self, value):
        safe, reason = is_target_safe(value)
        if not safe:
            raise serializers.ValidationError(reason)
        return value.strip()


class AssetViewSet(OrganizationQuerysetMixin, viewsets.ModelViewSet):
    queryset = Asset.objects.filter(is_active=True)
    serializer_class = AssetSerializer
    permission_classes = [IsOrgMember]
    filterset_fields = ['asset_type', 'verification_status']
    search_fields = ['name', 'target', 'description']

    def get_permissions(self):
        if self.action in ['manual_approve']:
            return [IsPlatformAdmin()]
        if self.action in ['destroy']:
            return [IsOrgAdmin()]
        return [IsOrgMember()]

    def perform_create(self, serializer):
        user = self.request.user
        org = user.organization
        if not org:
            raise PermissionDenied("User must belong to an organization to add assets.")

        # Enforce subscription asset limit on backend
        sub = org.active_subscription
        if sub:
            if sub.is_expired or sub.status in ['expired', 'suspended']:
                raise PermissionDenied("Your subscription is expired or suspended.")
            current_count = org.assets.filter(is_active=True).count()
            if not sub.can_add_asset(current_count):
                raise PermissionDenied(
                    f"Asset limit reached ({sub.plan.max_assets} max on {sub.plan.name} plan). Upgrade your subscription."
                )

        target = serializer.validated_data['target']
        if Asset.objects.filter(organization=org, target=target, is_active=True).exists():
            raise ValidationError({"target": "This target already exists in your organization."})

        asset = serializer.save(organization=org, added_by=user)
        log_action(
            user=user,
            action=AuditLog.Action.CREATE,
            description=f"Added asset {asset.name} ({asset.target})",
            organization=org,
            target_model='Asset',
            target_id=asset.id,
        )

    def perform_destroy(self, instance):
        instance.is_active = False
        instance.save(update_fields=['is_active'])
        log_action(
            user=self.request.user,
            action=AuditLog.Action.DELETE,
            description=f"Deactivated asset {instance.name} ({instance.target})",
            organization=instance.organization,
            target_model='Asset',
            target_id=instance.id,
        )

    @action(detail=True, methods=['post'])
    def verify(self, request, pk=None):
        asset = self.get_object()
        if asset.is_verified:
            return Response({'verified': True, 'message': 'Asset is already verified.'})

        method = request.data.get('method')
        if method and method in dict(Asset.VerificationMethod.choices):
            asset.verification_method = method
            asset.save(update_fields=['verification_method'])

        ok, msg = AssetVerifier.verify(asset, user=request.user)
        if ok:
            log_action(
                user=request.user,
                action=AuditLog.Action.VERIFY_ASSET,
                description=f"Verified ownership of {asset.target} via {asset.verification_method}",
                organization=asset.organization,
                target_model='Asset',
                target_id=asset.id,
            )
            return Response({'verified': True, 'message': msg, 'asset': AssetSerializer(asset).data})
        return Response({'verified': False, 'message': msg}, status=status.HTTP_400_BAD_REQUEST)

    @action(detail=True, methods=['post'])
    def manual_approve(self, request, pk=None):
        asset = self.get_object()
        asset.verification_status = Asset.VerificationStatus.MANUAL_APPROVED
        asset.verification_method = Asset.VerificationMethod.MANUAL
        asset.verified_at = timezone.now()
        asset.verified_by = request.user
        asset.save(update_fields=['verification_status', 'verification_method', 'verified_at', 'verified_by'])
        log_action(
            user=request.user,
            action=AuditLog.Action.VERIFY_ASSET,
            description=f"Platform Admin manually approved asset {asset.target}",
            organization=asset.organization,
            target_model='Asset',
            target_id=asset.id,
        )
        return Response({'verified': True, 'asset': AssetSerializer(asset).data})
