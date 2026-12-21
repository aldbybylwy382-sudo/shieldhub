from django.contrib import admin
from .models import Asset


@admin.register(Asset)
class AssetAdmin(admin.ModelAdmin):
    list_display = ['name', 'target', 'asset_type', 'organization', 'verification_status', 'latest_score']
    list_filter = ['asset_type', 'verification_status', 'is_active']
    search_fields = ['name', 'target', 'organization__name']
    readonly_fields = ['verification_token', 'verified_at', 'created_at']
