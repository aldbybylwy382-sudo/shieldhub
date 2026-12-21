from django.contrib import admin
from .models import Vulnerability, SecurityScore


@admin.register(Vulnerability)
class VulnerabilityAdmin(admin.ModelAdmin):
    list_display = ['title', 'severity', 'source', 'status', 'organization', 'created_at']
    list_filter = ['severity', 'source', 'status']
    search_fields = ['title', 'cve_id', 'organization__name']
    readonly_fields = ['fingerprint', 'created_at', 'updated_at']


@admin.register(SecurityScore)
class SecurityScoreAdmin(admin.ModelAdmin):
    list_display = ['scan_job', 'score', 'category', 'total_vulnerabilities', 'calculated_at']
    list_filter = ['category']
    readonly_fields = ['calculated_at']
