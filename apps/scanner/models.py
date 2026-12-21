"""
ShieldHub — Scanner Models
"""
import uuid
from django.db import models
from django.utils.translation import gettext_lazy as _
from django.utils import timezone


class ScanJob(models.Model):
    class ScanType(models.TextChoices):
        QUICK = 'quick', _('Quick Scan')
        STANDARD = 'standard', _('Standard Scan')
        COMPREHENSIVE = 'comprehensive', _('Comprehensive Scan')

    class Status(models.TextChoices):
        PENDING = 'pending', _('Pending')
        RUNNING = 'running', _('Running')
        COMPLETED = 'completed', _('Completed')
        FAILED = 'failed', _('Failed')
        CANCELLED = 'cancelled', _('Cancelled')

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    organization = models.ForeignKey(
        'organizations.Organization',
        on_delete=models.CASCADE,
        related_name='scan_jobs'
    )
    asset = models.ForeignKey(
        'assets.Asset',
        on_delete=models.CASCADE,
        related_name='scan_jobs'
    )
    initiated_by = models.ForeignKey(
        'accounts.User',
        on_delete=models.SET_NULL,
        null=True,
        related_name='initiated_scans'
    )
    scan_type = models.CharField(
        max_length=20, choices=ScanType.choices,
        default=ScanType.QUICK
    )
    status = models.CharField(
        max_length=20, choices=Status.choices,
        default=Status.PENDING
    )

    # Tools used
    use_nmap = models.BooleanField(default=True)
    use_nikto = models.BooleanField(default=False)

    # Celery task tracking
    celery_task_id = models.CharField(max_length=255, blank=True)

    # Timing
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    # Progress
    progress_percent = models.IntegerField(default=0)
    current_step = models.CharField(max_length=200, blank=True)

    # Error info
    error_message = models.TextField(blank=True)

    # Nmap config
    nmap_flags = models.CharField(max_length=500, blank=True)
    # Nikto config
    nikto_flags = models.CharField(max_length=500, blank=True)

    class Meta:
        verbose_name = _('Scan Job')
        verbose_name_plural = _('Scan Jobs')
        ordering = ['-created_at']

    def __str__(self):
        return f"Scan #{str(self.id)[:8]} — {self.asset.name} ({self.scan_type})"

    @property
    def duration(self):
        if self.started_at and self.completed_at:
            return (self.completed_at - self.started_at).total_seconds()
        return None

    def mark_running(self):
        self.status = self.Status.RUNNING
        self.started_at = timezone.now()
        self.save(update_fields=['status', 'started_at'])

    def mark_completed(self):
        self.status = self.Status.COMPLETED
        self.completed_at = timezone.now()
        self.progress_percent = 100
        self.save(update_fields=['status', 'completed_at', 'progress_percent'])

    def mark_failed(self, error=''):
        self.status = self.Status.FAILED
        self.completed_at = timezone.now()
        self.error_message = error
        self.save(update_fields=['status', 'completed_at', 'error_message'])

    def cancel(self):
        from celery.app.control import revoke
        if self.celery_task_id:
            try:
                from config.celery import app as celery_app
                celery_app.control.revoke(self.celery_task_id, terminate=True)
            except Exception:
                pass
        self.status = self.Status.CANCELLED
        self.completed_at = timezone.now()
        self.save(update_fields=['status', 'completed_at'])


class RawScanResult(models.Model):
    """Stores raw output from scanner tools — never modified"""
    class Tool(models.TextChoices):
        NMAP = 'nmap', 'Nmap'
        NIKTO = 'nikto', 'Nikto'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    scan_job = models.ForeignKey(
        ScanJob, on_delete=models.CASCADE,
        related_name='raw_results'
    )
    tool = models.CharField(max_length=10, choices=Tool.choices)
    raw_output = models.TextField()          # Raw text/XML/JSON output
    parsed_data = models.JSONField(default=dict)  # Parsed structured data
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _('Raw Scan Result')
        verbose_name_plural = _('Raw Scan Results')

    def __str__(self):
        return f"{self.tool} result for {self.scan_job_id}"
