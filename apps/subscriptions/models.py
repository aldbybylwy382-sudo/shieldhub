"""
ShieldHub — Subscriptions & Plans
"""
import uuid
from django.db import models
from django.utils.translation import gettext_lazy as _
from django.utils import timezone


class Plan(models.Model):
    class ScanDepth(models.TextChoices):
        QUICK = 'quick', _('Quick Only')
        STANDARD = 'quick_standard', _('Quick + Standard')
        ALL = 'all', _('All Levels (Comprehensive)')

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=100, verbose_name=_('Plan Name'))
    name_ar = models.CharField(max_length=100, verbose_name=_('Plan Name (Arabic)'), blank=True)
    description = models.TextField(blank=True)
    description_ar = models.TextField(blank=True)

    # Limits
    max_assets = models.IntegerField(
        default=2,
        help_text=_('Maximum number of assets. -1 = unlimited')
    )
    max_scans_monthly = models.IntegerField(
        default=5,
        help_text=_('Maximum scans per month. -1 = unlimited')
    )
    scan_depth_allowed = models.CharField(
        max_length=20, choices=ScanDepth.choices,
        default=ScanDepth.QUICK
    )
    max_users = models.IntegerField(
        default=2,
        help_text=_('Maximum users per organization. -1 = unlimited')
    )

    # Pricing (for future payment integration)
    price_monthly = models.DecimalField(max_digits=10, decimal_places=2, default=0)
    price_yearly = models.DecimalField(max_digits=10, decimal_places=2, default=0)
    currency = models.CharField(max_length=3, default='USD')

    # Duration
    duration_days = models.IntegerField(default=30, help_text=_('Subscription duration in days'))

    is_active = models.BooleanField(default=True)
    is_featured = models.BooleanField(default=False)
    display_order = models.IntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _('Plan')
        verbose_name_plural = _('Plans')
        ordering = ['display_order', 'price_monthly']

    def __str__(self):
        return self.name

    def allows_scan_type(self, scan_type):
        if self.scan_depth_allowed == self.ScanDepth.ALL:
            return True
        if self.scan_depth_allowed == self.ScanDepth.STANDARD:
            return scan_type in ['quick', 'standard']
        return scan_type == 'quick'


class Subscription(models.Model):
    class Status(models.TextChoices):
        ACTIVE = 'active', _('Active')
        EXPIRED = 'expired', _('Expired')
        SUSPENDED = 'suspended', _('Suspended')
        TRIAL = 'trial', _('Trial')

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    organization = models.ForeignKey(
        'organizations.Organization',
        on_delete=models.CASCADE,
        related_name='subscriptions'
    )
    plan = models.ForeignKey(Plan, on_delete=models.PROTECT, related_name='subscriptions')
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.TRIAL)

    started_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()
    is_active = models.BooleanField(default=True)

    # Usage tracking (reset monthly)
    scans_used_this_month = models.IntegerField(default=0)
    usage_reset_date = models.DateField(null=True, blank=True)

    # Assigned by platform admin
    assigned_by = models.ForeignKey(
        'accounts.User',
        on_delete=models.SET_NULL,
        null=True, blank=True
    )
    notes = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _('Subscription')
        verbose_name_plural = _('Subscriptions')
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.organization.name} — {self.plan.name}"

    @property
    def is_expired(self):
        return timezone.now() > self.expires_at

    @property
    def days_remaining(self):
        delta = self.expires_at - timezone.now()
        return max(0, delta.days)

    def can_add_asset(self, current_count):
        """Check if org can add more assets"""
        if self.plan.max_assets == -1:
            return True
        return current_count < self.plan.max_assets

    def can_run_scan(self):
        """Check if org can run more scans this month"""
        self._reset_monthly_usage_if_needed()
        if self.plan.max_scans_monthly == -1:
            return True
        return self.scans_used_this_month < self.plan.max_scans_monthly

    def can_use_scan_type(self, scan_type):
        return self.plan.allows_scan_type(scan_type)

    def increment_scan_count(self):
        self._reset_monthly_usage_if_needed()
        Subscription.objects.filter(id=self.id).update(
            scans_used_this_month=models.F('scans_used_this_month') + 1
        )

    def _reset_monthly_usage_if_needed(self):
        from datetime import date
        today = date.today()
        if not self.usage_reset_date or self.usage_reset_date.month != today.month:
            Subscription.objects.filter(id=self.id).update(
                scans_used_this_month=0,
                usage_reset_date=today
            )
            self.scans_used_this_month = 0
            self.usage_reset_date = today
