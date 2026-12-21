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
    vulns = _get_org_vulns(request.user)
    severity = request.GET.get('severity', '')
    source = request.GET.get('source', '')
    status_filter = request.GET.get('status', '')

    if severity:
        vulns = vulns.filter(severity=severity)
    if source:
        vulns = vulns.filter(source=source)
    if status_filter:
        vulns = vulns.filter(status=status_filter)

    return render(request, 'results/list.html', {
        'vulnerabilities': vulns[:200],
        'severity_filter': severity,
        'source_filter': source,
        'status_filter': status_filter,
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
