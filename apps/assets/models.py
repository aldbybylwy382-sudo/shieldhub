"""
ShieldHub — Assets (Digital Assets with Ownership Verification)
"""
import uuid
from django.db import models
from django.utils.translation import gettext_lazy as _
from django.utils import timezone


class Asset(models.Model):
    class AssetType(models.TextChoices):
        DOMAIN = 'domain', _('Domain / Website')
        IP_ADDRESS = 'ip', _('IP Address')
        IP_RANGE = 'ip_range', _('IP Range / CIDR')
        WEB_APP = 'webapp', _('Web Application')
        API_ENDPOINT = 'api', _('API Endpoint')

    class VerificationMethod(models.TextChoices):
        DNS_TXT = 'dns_txt', _('DNS TXT Record')
        HTML_FILE = 'html_file', _('HTML File Upload')
        MANUAL = 'manual', _('Manual Verification by Admin')

    class VerificationStatus(models.TextChoices):
        PENDING = 'pending', _('Pending Verification')
        VERIFIED = 'verified', _('Verified')
        FAILED = 'failed', _('Verification Failed')
        MANUAL_APPROVED = 'manual_approved', _('Manually Approved')

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    organization = models.ForeignKey(
        'organizations.Organization',
        on_delete=models.CASCADE,
        related_name='assets',
        verbose_name=_('Organization')
    )
    name = models.CharField(max_length=200, verbose_name=_('Asset Name'))
    asset_type = models.CharField(
        max_length=20, choices=AssetType.choices,
        verbose_name=_('Asset Type')
    )
    target = models.CharField(
        max_length=500,
        verbose_name=_('Target (IP/Domain/URL)'),
        help_text=_('The IP address, domain, or URL to scan')
    )
    description = models.TextField(blank=True, verbose_name=_('Description'))
    tags = models.CharField(max_length=500, blank=True, help_text=_('Comma-separated tags'))

    # Ownership Verification
    verification_status = models.CharField(
        max_length=20,
        choices=VerificationStatus.choices,
        default=VerificationStatus.PENDING
    )
    verification_method = models.CharField(
        max_length=20,
        choices=VerificationMethod.choices,
        default=VerificationMethod.DNS_TXT
    )
    verification_token = models.UUIDField(default=uuid.uuid4, editable=False)
    verified_at = models.DateTimeField(null=True, blank=True)
    verified_by = models.ForeignKey(
        'accounts.User',
        on_delete=models.SET_NULL,
        null=True, blank=True,
        related_name='verified_assets'
    )

    # Metadata
    is_active = models.BooleanField(default=True)
    added_by = models.ForeignKey(
        'accounts.User',
        on_delete=models.SET_NULL,
        null=True,
        related_name='added_assets'
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    # Risk tracking
    latest_score = models.FloatField(null=True, blank=True, verbose_name=_('Latest Security Score'))
    latest_scan_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = _('Asset')
        verbose_name_plural = _('Assets')
        ordering = ['-created_at']
        unique_together = [['organization', 'target']]

    def __str__(self):
        return f"{self.name} ({self.target})"

    @property
    def is_verified(self):
        return self.verification_status in [
            self.VerificationStatus.VERIFIED,
            self.VerificationStatus.MANUAL_APPROVED
        ]

    @property
    def dns_txt_instruction(self):
        return f"shieldhub-verify={self.verification_token}"

    @property
    def html_file_instruction(self):
        return f"/.well-known/shieldhub-{self.verification_token}.html"

    def mark_verified(self, method, user=None):
        self.verification_status = self.VerificationStatus.VERIFIED
        self.verification_method = method
        self.verified_at = timezone.now()
        self.verified_by = user
        self.save(update_fields=['verification_status', 'verification_method', 'verified_at', 'verified_by'])
