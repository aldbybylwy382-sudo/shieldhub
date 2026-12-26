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

    def _build_impact_summary(self, is_arabic: bool = True) -> str:
        text = f"{self.title} {self.title_ar} {self.description}".lower()
        port = self.affected_port
        if any(k in text for k in ['database', 'قاعدة بيانات', 'mysql', 'postgres', 'mongo', 'redis']) or port in (3306, 5432, 1433, 27017, 6379):
            return (
                "ضرر محتمل عالٍ: كشف منفذ قاعدة البيانات للإنترنت يعرّضها لهجمات التخمين الآلي لكلمات المرور أو استغلال ثغرات الإصدارات القديمة، ما قد يؤدي لتسريب بيانات المنشأة أو تعديلها أو تعطيل الخدمة."
                if is_arabic else
                "High impact: Exposing a database port publicly invites automated credential brute-forcing or exploitation of outdated versions, risking unauthorized data disclosure, tampering, or downtime."
            )
        if any(k in text for k in ['version disclosure', 'كشف إصدار', 'banner', 'server']):
            return (
                "ضرر معلوماتي/تمهيدي: يكشف رقم الإصدار الدقيق للبرنامج مما يسهّل على المهاجم في مرحلة جمع المعلومات (Reconnaissance) البحث عن ثغرات منشورة (CVEs) تستهدف هذه النسخة إن لم تكن محدّثة."
                if is_arabic else
                "Reconnaissance impact: Exposing exact software versions helps attackers match published CVEs against this release if security patches are missing."
            )
        if any(k in text for k in ['x-frame', 'clickjacking', 'csp', 'content-security-policy', 'hsts', 'header', 'ترويسة']):
            return (
                "ضرر على زوار الموقع: غياب ترويسات الحماية قد يسمح بهجمات النقر المخادع (Clickjacking) أو حقن نصوص خبيثة (XSS) لسرقة جلسات المستخدمين أو خفض مستوى التشفير."
                if is_arabic else
                "User-facing impact: Missing security headers can allow Clickjacking, Cross-Site Scripting (XSS) session theft, or HTTPS downgrade attacks."
            )
        if any(k in text for k in ['ssl', 'tls', 'cipher', 'heartbleed', 'poodle', 'شهادة']):
            return (
                "ضرر على سرية الاتصال: ضعف إعدادات التشفير أو انتهاء الشهادة قد يتيح التنصت على البيانات المنقولة أو اعتراض جلسات المستخدمين (Man-in-the-Middle)."
                if is_arabic else
                "Transport security impact: Weak TLS/SSL settings or expired certificates can allow traffic eavesdropping or Man-in-the-Middle session interception."
            )
        if any(k in text for k in ['telnet', 'ftp', 'unencrypted', 'غير مشفر']) or port in (21, 23):
            return (
                "ضرر حرج على الحسابات: البروتوكول غير المشفر ينقل أسماء المستخدمين وكلمات المرور كنص واضح عبر الشبكة، مما يتيح التقاطها والاستيلاء على الحسابات."
                if is_arabic else
                "Critical credential impact: Cleartext protocols transmit usernames and passwords unencrypted, enabling network capture and account takeover."
            )
        if any(k in text for k in ['ssh', 'rdp', 'admin', 'إدارة']) or port in (22, 3389):
            return (
                "ضرر على التحكم بالخادم: ترك منافذ الإدارة مكشوفة للعامة يعرّض الخادم لمحاولات دخول وتخمين مستمرة قد تنتهي بالسيطرة غير المصرح بها على النظام."
                if is_arabic else
                "Administrative impact: Publicly exposed management ports attract constant brute-force attempts targeting unauthorized server control."
            )
        impacts = []
        if self.affects_confidentiality:
            impacts.append("كشف بيانات ومعلومات حساسة (السرية)" if is_arabic else "sensitive data disclosure (Confidentiality)")
        if self.affects_integrity:
            impacts.append("تعديل غير مصرح به للمحتوى أو البيانات (السلامة)" if is_arabic else "unauthorized data tampering (Integrity)")
        if self.affects_availability:
            impacts.append("تعطيل أو إبطاء الموقع والخدمة (التوافر)" if is_arabic else "service disruption or downtime (Availability)")
        joined = "، و".join(impacts) if is_arabic else ", and ".join(impacts)
        return (
            f"الضرر المحتمل إذا تُركت دون معالجة: قد تؤدي إلى {joined or 'جمع معلومات تقنية تساعد في هجمات لاحقة'}."
            if is_arabic else
            f"Potential impact if unaddressed: could lead to {joined or 'technical reconnaissance aiding further attacks'}."
        )

    @property
    def impact_summary_ar(self):
        return self._build_impact_summary(is_arabic=True)

    @property
    def impact_summary_en(self):
        return self._build_impact_summary(is_arabic=False)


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
