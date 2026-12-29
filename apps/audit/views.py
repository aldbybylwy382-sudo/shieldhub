"""
ShieldHub — Audit Log & In-App Notifications Web Views
"""
import json
from django.contrib.auth.decorators import login_required
from django.http import HttpResponse, JsonResponse
from django.shortcuts import render
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _
from django.views.decorators.http import require_POST
from apps.accounts.permissions import org_admin_required
from .models import AuditLog
from .siem import format_cef, format_siem_json


@login_required
@org_admin_required
def audit_log_list_view(request):
    if request.user.is_platform_admin:
        logs = AuditLog.objects.select_related('user', 'organization').all()
    elif request.user.organization:
        logs = AuditLog.objects.filter(organization=request.user.organization).select_related('user')
    else:
        logs = AuditLog.objects.none()

    action_filter = request.GET.get('action', '')
    if action_filter:
        logs = logs.filter(action=action_filter)

    return render(request, 'audit/list.html', {
        'logs': logs[:200],
        'action_filter': action_filter,
        'actions': AuditLog.Action.choices,
    })


@login_required
@org_admin_required
def audit_siem_export_view(request):
    """Export tenant-scoped security audit logs in SIEM-ready JSONL (ECS) or CEF format."""
    if request.user.is_platform_admin:
        qs = AuditLog.objects.select_related('user', 'organization').all()
    elif request.user.organization:
        qs = AuditLog.objects.filter(
            organization=request.user.organization
        ).select_related('user', 'organization')
    else:
        qs = AuditLog.objects.none()

    action_filter = request.GET.get('action', '')
    if action_filter:
        qs = qs.filter(action=action_filter)

    logs = qs[:1000]
    fmt = (request.GET.get('format') or 'jsonl').lower()
    stamp = timezone.now().strftime('%Y%m%d_%H%M')

    if fmt == 'cef':
        body = '\n'.join(format_cef(log) for log in logs) + ('\n' if logs else '')
        resp = HttpResponse(body, content_type='text/plain; charset=utf-8')
        resp['Content-Disposition'] = f'attachment; filename="shieldhub_siem_{stamp}.cef"'
        return resp

    body = '\n'.join(json.dumps(format_siem_json(log), ensure_ascii=False) for log in logs) + ('\n' if logs else '')
    resp = HttpResponse(body, content_type='application/x-ndjson; charset=utf-8')
    resp['Content-Disposition'] = f'attachment; filename="shieldhub_siem_{stamp}.jsonl"'
    return resp


@login_required
def notifications_api_view(request):
    """Return real-time tenant-scoped notifications from scans, critical findings, and subscriptions."""
    from apps.scanner.models import ScanJob
    from apps.results.models import Vulnerability

    user = request.user
    org = user.organization
    read_ids = set(request.session.get('read_notification_ids', []))
    items = []

    if org:
        scans = ScanJob.objects.filter(organization=org, status__in=['completed', 'failed']).select_related('asset').order_by('-completed_at', '-created_at')[:6]
        crit_vulns = Vulnerability.objects.filter(organization=org, severity='critical', status='open').select_related('scan_job__asset').order_by('-created_at')[:4]
        sub = org.active_subscription
    elif user.is_platform_admin:
        scans = ScanJob.objects.filter(status__in=['completed', 'failed']).select_related('asset').order_by('-completed_at', '-created_at')[:6]
        crit_vulns = Vulnerability.objects.filter(severity='critical', status='open').select_related('scan_job__asset').order_by('-created_at')[:4]
        sub = None
    else:
        scans = ScanJob.objects.none()
        crit_vulns = Vulnerability.objects.none()
        sub = None

    for v in crit_vulns:
        nid = f"crit-{v.pk}"
        items.append({
            'id': nid,
            'kind': 'critical',
            'title': _('ثغرة حرجة مكتشفة'),
            'detail': f"{v.title_ar or v.title} — {v.scan_job.asset.name}",
            'url': reverse('results:vulnerability_detail', args=[v.pk]),
            'time': v.created_at.strftime('%Y/%m/%d %H:%M'),
            'read': nid in read_ids,
        })

    for s in scans:
        nid = f"scan-{s.pk}-{s.status}"
        ts = s.completed_at or s.created_at
        if s.status == 'completed':
            items.append({
                'id': nid,
                'kind': 'scan_ok',
                'title': _('اكتمل الفحص الأمني'),
                'detail': f"{s.asset.name} ({s.asset.target})",
                'url': reverse('scanner:job_detail', args=[s.pk]),
                'time': ts.strftime('%Y/%m/%d %H:%M'),
                'read': nid in read_ids,
            })
        else:
            items.append({
                'id': nid,
                'kind': 'scan_fail',
                'title': _('فشل الفحص الأمني'),
                'detail': f"{s.asset.name} — {(s.error_message or '')[:80]}",
                'url': reverse('scanner:job_detail', args=[s.pk]),
                'time': ts.strftime('%Y/%m/%d %H:%M'),
                'read': nid in read_ids,
            })

    if sub and (sub.is_expired or sub.status in ['expired', 'suspended']):
        nid = f"sub-{sub.pk}-{sub.status}"
        items.append({
            'id': nid,
            'kind': 'subscription',
            'title': _('تنبيه حالة الاشتراك'),
            'detail': f"{sub.plan.name} — {sub.get_status_display()}",
            'url': reverse('subscriptions:my_subscription'),
            'time': sub.expires_at.strftime('%Y/%m/%d') if sub.expires_at else '',
            'read': nid in read_ids,
        })

    unread_count = sum(1 for item in items if not item['read'])
    return JsonResponse({'items': items, 'unread_count': unread_count})


@login_required
@require_POST
def notifications_mark_read_view(request):
    """Mark one or all notifications as read in the user session."""
    try:
        payload = json.loads(request.body.decode('utf-8') or '{}')
    except (ValueError, UnicodeDecodeError):
        payload = {}
    ids = payload.get('ids', [])
    read_ids = set(request.session.get('read_notification_ids', []))
    for nid in ids:
        if isinstance(nid, str):
            read_ids.add(nid)
    request.session['read_notification_ids'] = list(read_ids)[-100:]
    request.session.modified = True
    return JsonResponse({'ok': True, 'read_count': len(read_ids)})
