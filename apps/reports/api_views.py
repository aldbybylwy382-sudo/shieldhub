"""
ShieldHub — Reports API Serializers & ViewSets
Supports PDF/JSON generation, download, and secure token sharing with expiration.
"""
from datetime import timedelta
from django.conf import settings
from django.http import HttpResponse
from django.utils import timezone
from pathlib import Path
from rest_framework import serializers, viewsets, status, permissions
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.exceptions import PermissionDenied
from apps.accounts.permissions import OrganizationQuerysetMixin, IsOrgMember
from apps.audit.models import log_action, AuditLog
from apps.scanner.models import ScanJob
from .models import Report
from .generator import ShieldHubReportGenerator


class ReportSerializer(serializers.ModelSerializer):
    asset_name = serializers.CharField(source='scan_job.asset.name', read_only=True)
    share_url = serializers.CharField(read_only=True)
    is_share_valid = serializers.BooleanField(read_only=True)

    class Meta:
        model = Report
        fields = [
            'id', 'scan_job', 'organization', 'asset_name',
            'format', 'language', 'file_size',
            'is_shared', 'share_token', 'share_expires_at', 'share_url', 'is_share_valid',
            'created_at',
        ]
        read_only_fields = [
            'id', 'organization', 'file_size', 'share_token', 'created_at',
        ]


class ReportViewSet(OrganizationQuerysetMixin, viewsets.ModelViewSet):
    queryset = Report.objects.select_related('scan_job__asset', 'organization').all()
    serializer_class = ReportSerializer
    permission_classes = [IsOrgMember]
    http_method_names = ['get', 'post', 'delete', 'head', 'options']
    filterset_fields = ['format', 'language', 'scan_job']

    def perform_create(self, serializer):
        user = self.request.user
        scan_job = serializer.validated_data['scan_job']

        if not user.is_platform_admin and scan_job.organization_id != user.organization_id:
            raise PermissionDenied("Cannot generate report for another organization's scan.")

        fmt = serializer.validated_data.get('format', Report.Format.PDF)
        lang = serializer.validated_data.get('language', Report.Language.ARABIC)

        generator = ShieldHubReportGenerator(scan_job, language=lang)
        rel_dir = Path('reports') / str(scan_job.organization_id)
        abs_dir = Path(settings.MEDIA_ROOT) / rel_dir
        abs_dir.mkdir(parents=True, exist_ok=True)

        ext = 'json' if fmt == Report.Format.JSON else 'pdf'
        filename = f"shieldhub_report_{str(scan_job.id)[:8]}_{lang}.{ext}"
        abs_path = abs_dir / filename

        if fmt == Report.Format.JSON:
            content = generator.generate_json(output_path=str(abs_path))
        else:
            content = generator.generate(output_path=str(abs_path))

        report = serializer.save(
            organization=scan_job.organization,
            generated_by=user,
            file_path=str(rel_dir / filename),
            file_size=len(content),
        )

        log_action(
            user=user,
            action=AuditLog.Action.EXPORT,
            description=f"Generated {fmt.upper()} report ({lang}) for scan {scan_job.id}",
            organization=scan_job.organization,
            target_model='Report',
            target_id=report.id,
        )

    @action(detail=True, methods=['get'])
    def download(self, request, pk=None):
        report = self.get_object()
        abs_path = Path(settings.MEDIA_ROOT) / report.file_path
        if not abs_path.exists():
            generator = ShieldHubReportGenerator(report.scan_job, language=report.language)
            data = generator.generate_json() if report.format == 'json' else generator.generate()
        else:
            data = abs_path.read_bytes()

        content_type = 'application/json' if report.format == 'json' else 'application/pdf'
        ext = 'json' if report.format == 'json' else 'pdf'
        resp = HttpResponse(data, content_type=content_type)
        resp['Content-Disposition'] = f'attachment; filename="shieldhub_{str(report.id)[:8]}.{ext}"'
        return resp

    @action(detail=True, methods=['post'])
    def share(self, request, pk=None):
        report = self.get_object()
        enable = request.data.get('enable', True)
        days = int(request.data.get('expires_in_days', 7))
        report.is_shared = bool(enable)
        if enable:
            report.share_expires_at = timezone.now() + timedelta(days=max(1, min(days, 90)))
        report.save(update_fields=['is_shared', 'share_expires_at'])
        log_action(
            user=request.user,
            action=AuditLog.Action.SHARE,
            description=f"{'Enabled' if enable else 'Revoked'} share link for report {report.id}",
            organization=report.organization,
            target_model='Report',
            target_id=report.id,
        )
        return Response(ReportSerializer(report).data)
