"""
ShieldHub — Audit Log Web Views
"""
from django.contrib.auth.decorators import login_required
from django.shortcuts import render
from apps.accounts.permissions import org_admin_required
from .models import AuditLog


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
