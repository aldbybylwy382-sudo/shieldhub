"""
ShieldHub — Audit Log Middleware and Models
"""
import uuid
from django.db import models
from django.utils.translation import gettext_lazy as _
from django.utils import timezone


class AuditLog(models.Model):
    class Action(models.TextChoices):
        LOGIN = 'login', _('Login')
        LOGOUT = 'logout', _('Logout')
        LOGIN_FAILED = 'login_failed', _('Login Failed')
        CREATE = 'create', _('Create')
        UPDATE = 'update', _('Update')
        DELETE = 'delete', _('Delete')
        SCAN_START = 'scan_start', _('Scan Started')
        SCAN_CANCEL = 'scan_cancel', _('Scan Cancelled')
        EXPORT = 'export', _('Report Exported')
        SHARE = 'share', _('Report Shared')
        VERIFY_ASSET = 'verify_asset', _('Asset Verified')
        ADMIN_ACTION = 'admin_action', _('Admin Action')

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        'accounts.User',
        on_delete=models.SET_NULL,
        null=True, blank=True,
        related_name='audit_logs'
    )
    organization = models.ForeignKey(
        'organizations.Organization',
        on_delete=models.SET_NULL,
        null=True, blank=True,
        related_name='audit_logs'
    )
    action = models.CharField(max_length=30, choices=Action.choices)
    target_model = models.CharField(max_length=100, blank=True)
    target_id = models.CharField(max_length=100, blank=True)
    description = models.TextField()
    extra_data = models.JSONField(default=dict)

    # Request metadata
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=500, blank=True)

    timestamp = models.DateTimeField(default=timezone.now, db_index=True)

    class Meta:
        verbose_name = _('Audit Log')
        verbose_name_plural = _('Audit Logs')
        ordering = ['-timestamp']
        indexes = [
            models.Index(fields=['organization', '-timestamp']),
            models.Index(fields=['user', '-timestamp']),
            models.Index(fields=['action', '-timestamp']),
        ]

    def __str__(self):
        return f"[{self.timestamp:%Y-%m-%d %H:%M}] {self.action} by {self.user}"


def log_action(user, action, description, organization=None,
               target_model='', target_id='', extra_data=None,
               ip_address=None, user_agent=''):
    """Utility function to create audit log entries and emit SIEM JSONL events."""
    entry = AuditLog.objects.create(
        user=user,
        organization=organization or (user.organization if user and not user.is_platform_admin else None),
        action=action,
        target_model=target_model,
        target_id=str(target_id),
        description=description,
        extra_data=extra_data or {},
        ip_address=ip_address,
        user_agent=user_agent[:500],
    )
    from .siem import emit_siem_log
    emit_siem_log(entry)
    return entry
