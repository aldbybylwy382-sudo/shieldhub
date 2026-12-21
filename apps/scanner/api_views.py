"""
ShieldHub — Scanner API Serializers & ViewSets
"""
from rest_framework import serializers, viewsets, status
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.exceptions import PermissionDenied, ValidationError
from apps.accounts.permissions import OrganizationQuerysetMixin, IsOrgMember
from apps.assets.models import Asset
from apps.scanner.engine import SCAN_PROFILES, is_target_safe
from apps.scanner.tasks import run_scan_task
from apps.audit.models import log_action, AuditLog
from .models import ScanJob, RawScanResult


class RawScanResultSerializer(serializers.ModelSerializer):
    class Meta:
        model = RawScanResult
        fields = ['id', 'tool', 'raw_output', 'parsed_data', 'created_at']


class ScanJobSerializer(serializers.ModelSerializer):
    asset_name = serializers.CharField(source='asset.name', read_only=True)
    asset_target = serializers.CharField(source='asset.target', read_only=True)
    status_display = serializers.CharField(source='get_status_display', read_only=True)
    scan_type_display = serializers.CharField(source='get_scan_type_display', read_only=True)
    duration = serializers.FloatField(read_only=True)
    score = serializers.SerializerMethodField()

    class Meta:
        model = ScanJob
        fields = [
            'id', 'organization', 'asset', 'asset_name', 'asset_target',
            'initiated_by', 'scan_type', 'scan_type_display',
            'status', 'status_display', 'use_nmap', 'use_nikto',
            'progress_percent', 'current_step', 'error_message',
            'nmap_flags', 'nikto_flags', 'duration', 'score',
            'created_at', 'started_at', 'completed_at',
        ]
        read_only_fields = [
            'id', 'organization', 'initiated_by', 'status', 'progress_percent',
            'current_step', 'error_message', 'nmap_flags', 'nikto_flags',
            'created_at', 'started_at', 'completed_at',
        ]

    def get_score(self, obj):
        score_obj = getattr(obj, 'security_score', None)
        if not score_obj:
            return None
        return {'score': score_obj.score, 'category': score_obj.category}


class ScanJobViewSet(OrganizationQuerysetMixin, viewsets.ModelViewSet):
    queryset = ScanJob.objects.select_related('asset', 'organization', 'initiated_by').all()
    serializer_class = ScanJobSerializer
    permission_classes = [IsOrgMember]
    http_method_names = ['get', 'post', 'head', 'options']
    filterset_fields = ['status', 'scan_type', 'asset']

    def perform_create(self, serializer):
        user = self.request.user
        asset = serializer.validated_data['asset']

        # Tenant isolation check
        if not user.is_platform_admin and asset.organization_id != user.organization_id:
            raise PermissionDenied("You do not have permission to scan this asset.")

        # Ownership verification check
        if not asset.is_verified:
            raise PermissionDenied("Asset ownership must be verified before scanning.")

        # Target safety check
        safe, reason = is_target_safe(asset.target)
        if not safe:
            raise ValidationError({"asset": reason})

        org = asset.organization
        scan_type = serializer.validated_data.get('scan_type', ScanJob.ScanType.QUICK)

        # Subscription limits check (backend enforcement)
        sub = org.active_subscription
        if sub:
            if sub.is_expired or sub.status in ['expired', 'suspended']:
                raise PermissionDenied("Subscription is expired or suspended.")
            if not sub.can_run_scan():
                raise PermissionDenied(
                    f"Monthly scan quota reached ({sub.plan.max_scans_monthly} max on {sub.plan.name} plan)."
                )
            if not sub.can_use_scan_type(scan_type):
                raise PermissionDenied(
                    f"Scan level '{scan_type}' is not included in your {sub.plan.name} plan."
                )

        profile = SCAN_PROFILES.get(scan_type, SCAN_PROFILES['quick'])
        use_nmap = serializer.validated_data.get('use_nmap', profile['use_nmap'])
        use_nikto = serializer.validated_data.get('use_nikto', profile['use_nikto'])

        if not (use_nmap or use_nikto):
            use_nmap = True

        scan_job = serializer.save(
            organization=org,
            initiated_by=user,
            use_nmap=use_nmap,
            use_nikto=use_nikto,
            nmap_flags=' '.join(profile['nmap_flags']) if use_nmap else '',
            nikto_flags=' '.join(profile['nikto_flags']) if use_nikto else '',
            status=ScanJob.Status.PENDING,
            current_step='Queued for execution...',
        )

        if sub:
            sub.increment_scan_count()

        log_action(
            user=user,
            action=AuditLog.Action.SCAN_START,
            description=f"Started {scan_type} scan on {asset.target}",
            organization=org,
            target_model='ScanJob',
            target_id=scan_job.id,
        )

        # Dispatch Celery background task
        run_scan_task.delay(str(scan_job.id))

    @action(detail=True, methods=['get'])
    def status(self, request, pk=None):
        job = self.get_object()
        return Response({
            'id': str(job.id),
            'status': job.status,
            'status_display': job.get_status_display(),
            'progress_percent': job.progress_percent,
            'current_step': job.current_step,
            'error_message': job.error_message,
            'started_at': job.started_at,
            'completed_at': job.completed_at,
        })

    @action(detail=True, methods=['post'])
    def cancel(self, request, pk=None):
        job = self.get_object()
        if job.status not in [ScanJob.Status.PENDING, ScanJob.Status.RUNNING]:
            return Response(
                {'detail': 'Only pending or running scans can be cancelled.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        job.cancel()
        log_action(
            user=request.user,
            action=AuditLog.Action.SCAN_CANCEL,
            description=f"Cancelled scan {job.id} on {job.asset.target}",
            organization=job.organization,
            target_model='ScanJob',
            target_id=job.id,
        )
        return Response({'status': job.status, 'detail': 'Scan cancelled.'})

    @action(detail=True, methods=['get'])
    def raw_results(self, request, pk=None):
        job = self.get_object()
        raws = job.raw_results.all()
        return Response(RawScanResultSerializer(raws, many=True).data)
