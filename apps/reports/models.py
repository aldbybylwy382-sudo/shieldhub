"""
ShieldHub — Reports Models
"""
import uuid
from django.db import models
from django.utils.translation import gettext_lazy as _
from django.utils import timezone


class Report(models.Model):
    class Format(models.TextChoices):
        PDF = 'pdf', 'PDF'
        JSON = 'json', 'JSON'

    class Language(models.TextChoices):
        ARABIC = 'ar', _('Arabic')
        ENGLISH = 'en', _('English')

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    scan_job = models.ForeignKey(
        'scanner.ScanJob',
        on_delete=models.CASCADE,
        related_name='reports'
    )
    organization = models.ForeignKey(
        'organizations.Organization',
        on_delete=models.CASCADE,
        related_name='reports'
    )
    generated_by = models.ForeignKey(
        'accounts.User',
        on_delete=models.SET_NULL,
        null=True,
        related_name='generated_reports'
    )

    format = models.CharField(max_length=5, choices=Format.choices, default=Format.PDF)
    language = models.CharField(max_length=5, choices=Language.choices, default=Language.ARABIC)

    file_path = models.CharField(max_length=500, blank=True)
    file_size = models.IntegerField(default=0)

    created_at = models.DateTimeField(auto_now_add=True)

    # Secure sharing
    share_token = models.UUIDField(default=uuid.uuid4, unique=True)
    share_expires_at = models.DateTimeField(null=True, blank=True)
    is_shared = models.BooleanField(default=False)

    class Meta:
        verbose_name = _('Report')
        verbose_name_plural = _('Reports')
        ordering = ['-created_at']

    def __str__(self):
        return f"Report [{self.format}] for {self.scan_job_id}"

    @property
    def share_url(self):
        from django.urls import reverse
        return reverse('reports:shared_report', kwargs={'token': self.share_token})

    @property
    def is_share_valid(self):
        if not self.is_shared:
            return False
        if self.share_expires_at and timezone.now() > self.share_expires_at:
            return False
        return True
