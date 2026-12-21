from django.contrib import admin
from .models import ScanJob, RawScanResult


@admin.register(ScanJob)
class ScanJobAdmin(admin.ModelAdmin):
    list_display = ['id', 'asset', 'scan_type', 'status', 'initiated_by', 'created_at']
    list_filter = ['scan_type', 'status']
    search_fields = ['asset__name', 'organization__name']
    readonly_fields = ['id', 'celery_task_id', 'started_at', 'completed_at', 'created_at']


@admin.register(RawScanResult)
class RawScanResultAdmin(admin.ModelAdmin):
    list_display = ['scan_job', 'tool', 'created_at']
    list_filter = ['tool']
    readonly_fields = ['created_at']
