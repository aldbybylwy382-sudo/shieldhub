"""
ShieldHub — Vulnerability Results Models
"""
import uuid
from django.db import models
from django.utils.translation import gettext_lazy as _
from apps.scoring.calculator import calculate_security_score, get_cia_multiplier_for_vuln, get_weights


class Vulnerability(models.Model):
    class Severity(models.TextChoices):
        CRITICAL = 'critical', _('Critical')
        HIGH = 'high', _('High')
        MEDIUM = 'medium', _('Medium')
        LOW = 'low', _('Low')
        INFO = 'info', _('Informational')

    class Source(models.TextChoices):
        NMAP = 'nmap', 'Nmap'
        NIKTO = 'nikto', 'Nikto'
        MANUAL = 'manual', _('Manual')

    class Status(models.TextChoices):
        OPEN = 'open', _('Open')
        IN_PROGRESS = 'in_progress', _('In Progress')
        RESOLVED = 'resolved', _('Resolved')
        ACCEPTED = 'accepted', _('Risk Accepted')
        FALSE_POSITIVE = 'false_positive', _('False Positive')

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    scan_job = models.ForeignKey(
        'scanner.ScanJob',
        on_delete=models.CASCADE,
        related_name='vulnerabilities'
    )
    organization = models.ForeignKey(
        'organizations.Organization',
        on_delete=models.CASCADE,
        related_name='vulnerabilities'
    )

    # Core vulnerability info
    title = models.CharField(max_length=500, verbose_name=_('Title'))
    title_ar = models.CharField(max_length=500, blank=True, verbose_name=_('Title (Arabic)'))
    description = models.TextField(verbose_name=_('Description'))
    description_ar = models.TextField(blank=True, verbose_name=_('Description (Arabic)'))
    severity = models.CharField(max_length=10, choices=Severity.choices)
    source = models.CharField(max_length=10, choices=Source.choices)

    # CVE / Reference
    cve_id = models.CharField(max_length=50, blank=True, verbose_name=_('CVE ID'))
    reference_url = models.URLField(blank=True, verbose_name=_('Reference URL'))

    # CIA Impact
    affects_confidentiality = models.BooleanField(default=False)
    affects_integrity = models.BooleanField(default=False)
    affects_availability = models.BooleanField(default=False)

    # Network details
    affected_port = models.IntegerField(null=True, blank=True)
    affected_protocol = models.CharField(max_length=10, blank=True)
    affected_service = models.CharField(max_length=100, blank=True)
    affected_path = models.CharField(max_length=500, blank=True)

    # CVSS Score
    cvss_score = models.FloatField(null=True, blank=True)

    # Deduplication hash
    fingerprint = models.CharField(max_length=64, blank=True, db_index=True)

    # Status tracking
    status = models.CharField(
        max_length=20, choices=Status.choices,
        default=Status.OPEN
    )

    # AI-generated content
    ai_explanation = models.TextField(blank=True)
    ai_explanation_ar = models.TextField(blank=True)
    ai_recommendation = models.TextField(blank=True)
    ai_recommendation_ar = models.TextField(blank=True)
    ai_priority = models.IntegerField(default=3, help_text=_('1=highest priority'))
    ai_source = models.CharField(max_length=20, default='fallback')

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _('Vulnerability')
        verbose_name_plural = _('Vulnerabilities')
        ordering = [
            models.Case(
                models.When(severity='critical', then=0),
                models.When(severity='high', then=1),
                models.When(severity='medium', then=2),
                models.When(severity='low', then=3),
                models.When(severity='info', then=4),
                default=5,
                output_field=models.IntegerField()
            ),
            '-created_at'
        ]

    def __str__(self):
        return f"[{self.severity.upper()}] {self.title}"

    @property
    def cia_multiplier(self):
        return get_cia_multiplier_for_vuln(self)

    @property
    def score_weight(self):
        return get_weights().get(self.severity, 0)

    @property
    def score_contribution(self):
        return round(self.score_weight * self.cia_multiplier, 2)


class SecurityScore(models.Model):
    """Computed security score for a scan job"""
    class Category(models.TextChoices):
        EXCELLENT = 'excellent', _('Excellent')
        GOOD = 'good', _('Good')
        WARNING = 'warning', _('Warning')
        CRITICAL = 'critical', _('Critical Risk')

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    scan_job = models.OneToOneField(
        'scanner.ScanJob',
        on_delete=models.CASCADE,
        related_name='security_score'
    )
    organization = models.ForeignKey(
        'organizations.Organization',
        on_delete=models.CASCADE,
        related_name='security_scores'
    )
    asset = models.ForeignKey(
        'assets.Asset',
        on_delete=models.CASCADE,
        related_name='security_scores'
    )

    score = models.FloatField(verbose_name=_('Security Score'))
    category = models.CharField(max_length=20, choices=Category.choices)

    # Breakdown
    critical_count = models.IntegerField(default=0)
    high_count = models.IntegerField(default=0)
    medium_count = models.IntegerField(default=0)
    low_count = models.IntegerField(default=0)
    info_count = models.IntegerField(default=0)
    total_vulnerabilities = models.IntegerField(default=0)

    # Score components (for detailed view)
    score_breakdown = models.JSONField(default=dict)

    # Executive Summary (cached from Gemini or Fallback)
    executive_summary_ar = models.TextField(blank=True)
    executive_summary_en = models.TextField(blank=True)
    ai_engine_used = models.CharField(max_length=20, default='fallback')

    # Previous score for comparison
    previous_score = models.FloatField(null=True, blank=True)
    score_change = models.FloatField(null=True, blank=True)

    calculated_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _('Security Score')
        ordering = ['-calculated_at']

    def __str__(self):
        return f"Score: {self.score:.1f} ({self.category}) — {self.scan_job_id}"

    @staticmethod
    def calculate(vulnerabilities, previous_score=None):
        return calculate_security_score(vulnerabilities, previous_score=previous_score)
