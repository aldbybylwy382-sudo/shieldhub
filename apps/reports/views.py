"""
ShieldHub — Reports Web Views
Generate PDF/JSON, view interactive report, download, and manage secure sharing.
"""
from datetime import timedelta
from pathlib import Path
from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.http import HttpResponse
from django.shortcuts import render, redirect, get_object_or_404
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from apps.audit.models import log_action, AuditLog
from apps.scanner.models import ScanJob
from .models import Report
from .generator import ShieldHubReportGenerator


def _get_org_reports(user):
    if user.is_platform_admin:
        return Report.objects.select_related('scan_job__asset', 'organization', 'generated_by')
    if user.organization:
        return Report.objects.filter(organization=user.organization).select_related('scan_job__asset', 'generated_by')
    return Report.objects.none()


@login_required
def report_list_view(request):
    reports = _get_org_reports(request.user)
    completed_scans = (
        ScanJob.objects.filter(status=ScanJob.Status.COMPLETED)
        if request.user.is_platform_admin
        else ScanJob.objects.filter(organization=request.user.organization, status=ScanJob.Status.COMPLETED)
    ).select_related('asset')[:20]

    return render(request, 'reports/list.html', {
        'reports': reports,
        'completed_scans': completed_scans,
    })


@login_required
def report_generate_view(request, scan_id):
    qs = ScanJob.objects.all() if request.user.is_platform_admin else ScanJob.objects.filter(organization=request.user.organization)
    scan_job = get_object_or_404(qs, pk=scan_id)

    if request.method == 'POST':
        fmt = request.POST.get('format', 'pdf')
        if fmt not in ['pdf', 'json']:
            fmt = 'pdf'
        lang = request.POST.get('language', 'ar')
        if lang not in ['ar', 'en']:
            lang = 'ar'
        mode = request.POST.get('report_mode', 'detailed')
        if mode not in ['detailed', 'summary']:
            mode = 'detailed'

        generator = ShieldHubReportGenerator(scan_job, language=lang, report_mode=mode)
        rel_dir = Path('reports') / str(scan_job.organization_id)
        abs_dir = Path(settings.MEDIA_ROOT) / rel_dir
        abs_dir.mkdir(parents=True, exist_ok=True)

        ext = 'json' if fmt == 'json' else 'pdf'
        filename = f"shieldhub_report_{str(scan_job.id)[:8]}_{lang}_{mode}.{ext}"
        abs_path = abs_dir / filename

        content = generator.generate_json(str(abs_path)) if fmt == 'json' else generator.generate(str(abs_path))

        report = Report.objects.create(
            scan_job=scan_job,
            organization=scan_job.organization,
            generated_by=request.user,
            format=fmt,
            language=lang,
            file_path=str(rel_dir / filename),
            file_size=len(content),
        )

        log_action(
            user=request.user,
            action=AuditLog.Action.EXPORT,
            description=f"Generated {fmt.upper()} report ({lang}) for scan {scan_job.id}",
            organization=scan_job.organization,
            target_model='Report',
            target_id=report.id,
        )
        messages.success(request, _('تم توليد التقرير بنجاح'))
        return redirect('reports:detail', pk=report.pk)

    return redirect('reports:list')


@login_required
def report_detail_view(request, pk):
    report = get_object_or_404(_get_org_reports(request.user), pk=pk)
    score_obj = getattr(report.scan_job, 'security_score', None)
    vulns = report.scan_job.vulnerabilities.exclude(severity='info')
    share_absolute_url = request.build_absolute_uri(report.share_url)
    previous_reports = (
        _get_org_reports(request.user)
        .filter(scan_job__asset=report.scan_job.asset)
        .exclude(pk=report.pk)
        .select_related('scan_job__security_score')[:5]
    )
    report_mode = 'summary' if '_summary.' in (report.file_path or '') else 'detailed'
    return render(request, 'reports/detail.html', {
        'report': report,
        'score_obj': score_obj,
        'vulnerabilities': vulns,
        'share_absolute_url': share_absolute_url,
        'previous_reports': previous_reports,
        'report_mode': report_mode,
    })


@login_required
def report_regenerate_view(request, pk):
    report = get_object_or_404(_get_org_reports(request.user), pk=pk)
    if request.method == 'POST':
        mode = request.POST.get('report_mode') or ('summary' if '_summary.' in (report.file_path or '') else 'detailed')
        if mode not in ['detailed', 'summary']:
            mode = 'detailed'
        gen = ShieldHubReportGenerator(report.scan_job, language=report.language, report_mode=mode)
        rel_dir = Path('reports') / str(report.organization_id)
        abs_dir = Path(settings.MEDIA_ROOT) / rel_dir
        abs_dir.mkdir(parents=True, exist_ok=True)
        ext = 'json' if report.format == 'json' else 'pdf'
        filename = f"shieldhub_report_{str(report.scan_job_id)[:8]}_{report.language}_{mode}.{ext}"
        abs_path = abs_dir / filename
        content = gen.generate_json(str(abs_path)) if report.format == 'json' else gen.generate(str(abs_path))
        report.file_path = str(rel_dir / filename)
        report.file_size = len(content)
        report.save(update_fields=['file_path', 'file_size'])
        messages.success(request, _('تم إعادة إنشاء التقرير بالتصميم الاحترافي المحدّث بنجاح!'))
    return redirect('reports:detail', pk=report.pk)


def _safe_media_path(rel_path: str):
    if not rel_path:
        return None
    media_root = Path(settings.MEDIA_ROOT).resolve()
    candidate = (media_root / rel_path).resolve()
    try:
        candidate.relative_to(media_root)
    except ValueError:
        return None
    return candidate


@login_required
def report_download_view(request, pk):
    report = get_object_or_404(_get_org_reports(request.user), pk=pk)
    mode = 'summary' if '_summary.' in (report.file_path or '') else 'detailed'
    abs_path = _safe_media_path(report.file_path)
    if abs_path and abs_path.exists():
        data = abs_path.read_bytes()
    else:
        gen = ShieldHubReportGenerator(report.scan_job, language=report.language, report_mode=mode)
        data = gen.generate_json() if report.format == 'json' else gen.generate()

    content_type = 'application/json' if report.format == 'json' else 'application/pdf'
    ext = 'json' if report.format == 'json' else 'pdf'
    inline = request.GET.get('inline') == '1'
    disp = 'inline' if inline else 'attachment'
    resp = HttpResponse(data, content_type=content_type)
    resp['Content-Disposition'] = f'{disp}; filename="shieldhub_report_{str(report.id)[:8]}.{ext}"'
    if inline:
        resp['X-Frame-Options'] = 'SAMEORIGIN'
    return resp


@login_required
def report_share_toggle_view(request, pk):
    report = get_object_or_404(_get_org_reports(request.user), pk=pk)
    if request.method == 'POST':
        action_val = request.POST.get('action', 'enable')
        try:
            days = int(request.POST.get('expires_in_days', 7))
        except (TypeError, ValueError):
            days = 7
        if action_val == 'revoke':
            report.is_shared = False
            messages.info(request, _('تم إيقاف رابط المشاركة'))
        else:
            report.is_shared = True
            report.share_expires_at = timezone.now() + timedelta(days=max(1, min(days, 90)))
            messages.success(request, _('تم تفعيل رابط المشاركة الآمنة'))
        report.save(update_fields=['is_shared', 'share_expires_at'])
        log_action(
            user=request.user,
            action=AuditLog.Action.SHARE,
            description=f"Share {action_val} for report {report.id}",
            organization=report.organization,
            target_model='Report',
            target_id=report.id,
        )
    return redirect('reports:detail', pk=report.pk)


def shared_report_view(request, token):
    """Public token-gated report access (no login required if share link valid)."""
    report = get_object_or_404(Report, share_token=token)
    if not report.is_share_valid:
        return render(request, 'reports/shared.html', {'expired': True})

    score_obj = getattr(report.scan_job, 'security_score', None)
    vulns = report.scan_job.vulnerabilities.exclude(severity='info')

    if request.GET.get('download') == '1':
        abs_path = _safe_media_path(report.file_path)
        if abs_path and abs_path.exists():
            data = abs_path.read_bytes()
        else:
            gen = ShieldHubReportGenerator(report.scan_job, language=report.language)
            data = gen.generate_json() if report.format == 'json' else gen.generate()
        content_type = 'application/json' if report.format == 'json' else 'application/pdf'
        ext = 'json' if report.format == 'json' else 'pdf'
        resp = HttpResponse(data, content_type=content_type)
        resp['Content-Disposition'] = f'attachment; filename="shieldhub_shared_{str(report.id)[:8]}.{ext}"'
        return resp

    return render(request, 'reports/shared.html', {
        'expired': False,
        'report': report,
        'score_obj': score_obj,
        'vulnerabilities': vulns,
    })
