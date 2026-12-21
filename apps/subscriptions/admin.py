from django.contrib import admin
from .models import Plan, Subscription


@admin.register(Plan)
class PlanAdmin(admin.ModelAdmin):
    list_display = ['name', 'max_assets', 'max_scans_monthly', 'scan_depth_allowed', 'price_monthly', 'is_active']
    list_filter = ['is_active', 'scan_depth_allowed']
    ordering = ['display_order']


@admin.register(Subscription)
class SubscriptionAdmin(admin.ModelAdmin):
    list_display = ['organization', 'plan', 'status', 'expires_at', 'scans_used_this_month', 'is_active']
    list_filter = ['status', 'is_active', 'plan']
    search_fields = ['organization__name']
    readonly_fields = ['created_at']
