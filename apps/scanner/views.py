"""
ShieldHub — Scanner Web Views
"""
import json
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.shortcuts import render, redirect, get_object_or_404
from django.utils.translation import gettext_lazy as _
from apps.assets.models import Asset
from apps.scanner.engine import SCAN_PROFILES, is_target_safe
from apps.scanner.tasks import run_scan_task
from apps.audit.models import log_action, AuditLog
from .models import ScanJob


def _get_org_scans(user):
    if user.is_platform_admin:
        return ScanJob.objects.select_related('asset', 'organization', 'initiated_by')
    if user.organization:
        return ScanJob.objects.filter(organization=user.organization).select_related('asset', 'initiated_by')
    return ScanJob.objects.none()


@login_required
def scan_list_view(request):
    user = request.user
    org = user.organization
    scans = _get_org_scans(user)

    if org:
        verified_assets = Asset.objects.filter(
            organization=org, is_active=True,
            verification_status__in=['verified', 'manual_approved']
        )
        subscription = org.active_subscription
    elif user.is_platform_admin:
        verified_assets = Asset.objects.filter(
            is_active=True, verification_status__in=['verified', 'manual_approved']
        )
        subscription = None
    else:
        verified_assets = Asset.objects.none()
        subscription = None

    if request.method == 'POST':
        asset_id = request.POST.get('asset')
        scan_type = request.POST.get('scan_type', 'quick')
        use_nmap = request.POST.get('use_nmap') == 'on'
        use_nikto = request.POST.get('use_nikto') == 'on'

        asset = get_object_or_404(verified_assets, pk=asset_id)

        safe, reason = is_target_safe(asset.target)
        if not safe:
            messages.error(request, reason)
            return redirect('scanner:job_list')

        sub = asset.organization.active_subscription
        if sub:
            if sub.is_expired or sub.status in ['expired', 'suspended']:
                messages.error(request, _('اشتراك المنشأة منتهي أو موقوف'))
                return redirect('scanner:job_list')
            if not sub.can_run_scan():
                messages.error(request, _('تم استهلاك الحد الشهري للفحوصات في الباقة الحالية'))
                return redirect('scanner:job_list')
            if not sub.can_use_scan_type(scan_type):
                messages.error(request, _('مستوى الفحص المختار غير متاح في باقتك الحالية'))
                return redirect('scanner:job_list')

        profile = SCAN_PROFILES.get(scan_type, SCAN_PROFILES['quick'])
        if not (use_nmap or use_nikto):
            use_nmap = profile['use_nmap']
            use_nikto = profile['use_nikto']

        job = ScanJob.objects.create(
            organization=asset.organization,
            asset=asset,
            initiated_by=user,
            scan_type=scan_type,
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
            organization=asset.organization,
            target_model='ScanJob',
            target_id=job.id,
        )

        run_scan_task.delay(str(job.id))
        messages.success(request, _('تم إطلاق مهمة الفحص بنجاح!'))
        return redirect('scanner:job_detail', pk=job.pk)

    selected_asset = request.GET.get('asset', '')
    return render(request, 'scanner/list.html', {
        'scans': scans,
        'verified_assets': verified_assets,
        'scan_profiles': SCAN_PROFILES,
        'subscription': subscription,
        'selected_asset': selected_asset,
    })


@login_required
def scan_detail_view(request, pk):
    job = get_object_or_404(_get_org_scans(request.user), pk=pk)
    vulnerabilities = job.vulnerabilities.all()
    raw_results = job.raw_results.all()
    score_obj = getattr(job, 'security_score', None)

    open_ports = []
    for raw in raw_results:
        if raw.tool == 'nmap':
            open_ports.extend(raw.parsed_data.get('open_ports', []))

    sev_counts = {s: vulnerabilities.filter(severity=s).count() for s in ['critical', 'high', 'medium', 'low']}
    cia_counts = {
        'confidentiality': vulnerabilities.filter(affects_confidentiality=True).count(),
        'integrity': vulnerabilities.filter(affects_integrity=True).count(),
        'availability': vulnerabilities.filter(affects_availability=True).count(),
    }

    return render(request, 'scanner/detail.html', {
        'sev_counts_json': json.dumps(sev_counts),
        'cia_counts_json': json.dumps(cia_counts),
        'job': job,
        'vulnerabilities': vulnerabilities,
        'raw_results': raw_results,
        'score_obj': score_obj,
        'open_ports': open_ports,
    })


@login_required
def scan_cancel_view(request, pk):
    job = get_object_or_404(_get_org_scans(request.user), pk=pk)
    if request.method == 'POST' and job.status in [ScanJob.Status.PENDING, ScanJob.Status.RUNNING]:
        job.cancel()
        log_action(
            user=request.user,
            action=AuditLog.Action.SCAN_CANCEL,
            description=f"Cancelled scan {job.id}",
            organization=job.organization,
            target_model='ScanJob',
            target_id=job.id,
        )
        messages.info(request, _('تم إلغاء الفحص'))
    return redirect('scanner:job_detail', pk=job.pk)
