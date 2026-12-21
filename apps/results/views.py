"""
ShieldHub — Results (Vulnerabilities) Web Views
"""
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.shortcuts import render, redirect, get_object_or_404
from django.utils.translation import gettext_lazy as _
from .models import Vulnerability


def _get_org_vulns(user):
    if user.is_platform_admin:
        return Vulnerability.objects.select_related('scan_job__asset', 'organization')
    if user.organization:
        return Vulnerability.objects.filter(organization=user.organization).select_related('scan_job__asset')
    return Vulnerability.objects.none()


@login_required
def vulnerability_list_view(request):
    from django.db.models import Q
    from apps.assets.models import Asset

    base_vulns = _get_org_vulns(request.user)
    vulns = base_vulns
    q = request.GET.get('q', '').strip()
    severity = request.GET.get('severity', '')
    source = request.GET.get('source', '')
    status_filter = request.GET.get('status', '')
    asset_filter = request.GET.get('asset', '')
    sort_by = request.GET.get('sort', 'priority')

    if q:
        vulns = vulns.filter(
            Q(title__icontains=q) | Q(title_ar__icontains=q) | Q(cve_id__icontains=q) | Q(description__icontains=q)
        )
    if severity:
        vulns = vulns.filter(severity=severity)
    if source:
        vulns = vulns.filter(source=source)
    if status_filter:
        vulns = vulns.filter(status=status_filter)
    if asset_filter:
        vulns = vulns.filter(scan_job__asset_id=asset_filter)

    if sort_by == 'newest':
        vulns = vulns.order_by('-created_at')
    elif sort_by == 'score':
        vulns = sorted(vulns[:200], key=lambda v: v.score_contribution, reverse=True)
    else:
        vulns = vulns.order_by('ai_priority', '-created_at')

    if not isinstance(vulns, list):
        vulns = vulns[:200]

    if request.user.is_platform_admin:
        org_assets = Asset.objects.filter(is_active=True).order_by('name')
    elif request.user.organization:
        org_assets = Asset.objects.filter(organization=request.user.organization, is_active=True).order_by('name')
    else:
        org_assets = Asset.objects.none()

    sev_summary = {
        'critical': base_vulns.filter(severity='critical', status='open').count(),
        'high': base_vulns.filter(severity='high', status='open').count(),
        'medium': base_vulns.filter(severity='medium', status='open').count(),
        'low': base_vulns.filter(severity='low', status='open').count(),
    }

    return render(request, 'results/list.html', {
        'vulnerabilities': vulns,
        'q': q,
        'severity_filter': severity,
        'source_filter': source,
        'status_filter': status_filter,
        'asset_filter': asset_filter,
        'sort_by': sort_by,
        'org_assets': org_assets,
        'sev_summary': sev_summary,
        'severities': Vulnerability.Severity.choices,
        'statuses': Vulnerability.Status.choices,
    })


@login_required
def vulnerability_detail_view(request, pk):
    vuln = get_object_or_404(_get_org_vulns(request.user), pk=pk)

    if request.method == 'POST':
        new_status = request.POST.get('status')
        if new_status in dict(Vulnerability.Status.choices):
            vuln.status = new_status
            vuln.save(update_fields=['status'])
            messages.success(request, _('تم تحديث حالة الثغرة بنجاح'))
            return redirect('results:vulnerability_detail', pk=vuln.pk)

    return render(request, 'results/detail.html', {
        'vuln': vuln,
        'statuses': Vulnerability.Status.choices,
    })
