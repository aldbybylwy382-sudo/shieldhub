"""
ShieldHub — Subscriptions Web Views
"""
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.shortcuts import render, redirect, get_object_or_404
from django.utils.translation import gettext_lazy as _
from apps.accounts.permissions import platform_admin_required
from apps.audit.models import log_action, AuditLog
from .models import Plan, Subscription


@login_required
def my_subscription_view(request):
    org = request.user.organization
    subscription = org.active_subscription if org else None
    plans = Plan.objects.filter(is_active=True).order_by('display_order', 'price_monthly')
    asset_count = org.assets.filter(is_active=True).count() if org else 0
    user_count = org.members.filter(is_active=True).count() if org else 0

    return render(request, 'subscriptions/my_subscription.html', {
        'subscription': subscription,
        'plans': plans,
        'asset_count': asset_count,
        'user_count': user_count,
    })


@login_required
@platform_admin_required
def plan_list_view(request):
    if request.method == 'POST':
        action_type = request.POST.get('action_type', 'create')
        if action_type == 'create':
            plan = Plan.objects.create(
                name=request.POST.get('name', '').strip(),
                name_ar=request.POST.get('name_ar', '').strip(),
                max_assets=int(request.POST.get('max_assets', 2)),
                max_scans_monthly=int(request.POST.get('max_scans_monthly', 5)),
                max_users=int(request.POST.get('max_users', 2)),
                scan_depth_allowed=request.POST.get('scan_depth_allowed', 'quick'),
                duration_days=int(request.POST.get('duration_days', 30)),
                price_monthly=request.POST.get('price_monthly') or 0,
                is_active=True,
            )
            log_action(
                user=request.user,
                action=AuditLog.Action.ADMIN_ACTION,
                description=f"Created subscription plan: {plan.name}",
                target_model='Plan',
                target_id=plan.id,
            )
            messages.success(request, _('تم إنشاء الباقة بنجاح'))
            return redirect('subscriptions:plan_list')

        elif action_type == 'toggle':
            plan = get_object_or_404(Plan, pk=request.POST.get('plan_id'))
            plan.is_active = not plan.is_active
            plan.save(update_fields=['is_active'])
            messages.success(request, _('تم تحديث حالة الباقة'))
            return redirect('subscriptions:plan_list')

    plans = Plan.objects.all().order_by('display_order', 'price_monthly')
    return render(request, 'subscriptions/plans.html', {
        'plans': plans,
        'scan_depths': Plan.ScanDepth.choices,
    })
