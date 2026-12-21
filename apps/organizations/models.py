"""
ShieldHub — Organizations (Multi-Tenancy Core)
"""
import uuid
from django.db import models
from django.utils.translation import gettext_lazy as _
from django.utils.text import slugify


class Organization(models.Model):
    class Industry(models.TextChoices):
        FINANCE = 'finance', _('Finance & Banking')
        HEALTHCARE = 'healthcare', _('Healthcare')
        RETAIL = 'retail', _('Retail & E-Commerce')
        TECHNOLOGY = 'technology', _('Technology')
        GOVERNMENT = 'government', _('Government')
        EDUCATION = 'education', _('Education')
        MANUFACTURING = 'manufacturing', _('Manufacturing')
        OTHER = 'other', _('Other')

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=200, verbose_name=_('Organization Name'))
    slug = models.SlugField(max_length=200, unique=True, blank=True)
    industry = models.CharField(
        max_length=30, choices=Industry.choices,
        default=Industry.OTHER, verbose_name=_('Industry')
    )
    website = models.URLField(blank=True, verbose_name=_('Website'))
    country = models.CharField(max_length=100, blank=True, verbose_name=_('Country'))
    city = models.CharField(max_length=100, blank=True, verbose_name=_('City'))
    address = models.TextField(blank=True, verbose_name=_('Address'))
    logo = models.ImageField(upload_to='org_logos/', null=True, blank=True)
    contact_email = models.EmailField(blank=True, verbose_name=_('Contact Email'))
    contact_phone = models.CharField(max_length=20, blank=True)

    is_active = models.BooleanField(default=True, verbose_name=_('Active'))
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    # Platform notes (visible only to platform admin)
    admin_notes = models.TextField(blank=True)

    class Meta:
        verbose_name = _('Organization')
        verbose_name_plural = _('Organizations')
        ordering = ['name']

    def __str__(self):
        return self.name

    def save(self, *args, **kwargs):
        if not self.slug:
            self.slug = slugify(self.name)
            # Ensure uniqueness
            if Organization.objects.filter(slug=self.slug).exists():
                self.slug = f"{self.slug}-{str(self.id)[:8]}"
        super().save(*args, **kwargs)

    @property
    def active_subscription(self):
        from apps.subscriptions.models import Subscription
        return self.subscriptions.filter(is_active=True).first()

    @property
    def asset_count(self):
        return self.assets.filter(is_active=True).count()

    @property
    def total_scans(self):
        from apps.scanner.models import ScanJob
        return ScanJob.objects.filter(organization=self).count()
