"""
ShieldHub — Assets Web Views
"""
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.shortcuts import render, redirect, get_object_or_404
from django.utils.translation import gettext_lazy as _
from apps.scanner.engine import is_target_safe
from apps.audit.models import log_action, AuditLog
from .models import Asset
from .verifier import AssetVerifier


def _get_org_assets(user):
    if user.is_platform_admin:
        return Asset.objects.filter(is_active=True).select_related('organization')
    if user.organization:
        return Asset.objects.filter(organization=user.organization, is_active=True)
    return Asset.objects.none()


@login_required
def asset_list_view(request):
    org = request.user.organization
    assets = _get_org_assets(request.user)
    subscription = org.active_subscription if org else None

    if request.method == 'POST':
        if not org:
            messages.error(request, _('يجب أن يكون حسابك مرتبطاً بمنشأة لإضافة أصول'))
            return redirect('assets:list')

        # Enforce subscription limit on backend
        if subscription:
            if subscription.is_expired or subscription.status in ['expired', 'suspended']:
                messages.error(request, _('اشتراكك منتهي أو موقوف. يرجى تجديد الباقة.'))
                return redirect('assets:list')
            if not subscription.can_add_asset(assets.count()):
                messages.error(
                    request,
                    _('وصلت للحد الأقصى للأصول المسموح بها في باقتك الحالية.')
                )
                return redirect('assets:list')

        name = request.POST.get('name', '').strip()
        asset_type = request.POST.get('asset_type', 'domain')
        target = request.POST.get('target', '').strip()
        verification_method = request.POST.get('verification_method', 'dns_txt')
        description = request.POST.get('description', '').strip()

        safe, reason = is_target_safe(target)
        if not safe:
            messages.error(request, f"{_('الهدف محظور أمنياً:')} {reason}")
            return redirect('assets:list')

        if Asset.objects.filter(organization=org, target=target, is_active=True).exists():
            messages.error(request, _('هذا الهدف مسجل مسبقاً في منشأتك'))
            return redirect('assets:list')

        asset = Asset.objects.create(
            organization=org,
            name=name or target,
            asset_type=asset_type,
            target=target,
            verification_method=verification_method,
            description=description,
            added_by=request.user,
        )
        log_action(
            user=request.user,
            action=AuditLog.Action.CREATE,
            description=f"Added asset {asset.name} ({asset.target})",
            organization=org,
            target_model='Asset',
            target_id=asset.id,
        )
        messages.success(request, _('تمت إضافة الأصل بنجاح. يرجى إثبات الملكية قبل تشغيل الفحص.'))
        return redirect('assets:detail', pk=asset.pk)

    from django.db.models import Count, Max, Q

    total_assets_count = assets.count()
    q = request.GET.get('q', '').strip()
    type_filter = request.GET.get('type', '')
    status_filter = request.GET.get('status', '')
    sort_by = request.GET.get('sort', 'newest')

    assets = assets.annotate(
        open_vuln_count=Count(
            'scan_jobs__vulnerabilities',
            filter=Q(scan_jobs__vulnerabilities__status='open'),
            distinct=True,
        ),
        last_scan_at=Max('scan_jobs__created_at'),
    )

    if q:
        assets = assets.filter(Q(name__icontains=q) | Q(target__icontains=q))
    if type_filter:
        assets = assets.filter(asset_type=type_filter)
    if status_filter == 'verified':
        assets = assets.filter(verification_status__in=['verified', 'manual_approved'])
    elif status_filter == 'pending':
        assets = assets.exclude(verification_status__in=['verified', 'manual_approved'])

    if sort_by == 'name':
        assets = assets.order_by('name')
    elif sort_by == 'vulns':
        assets = assets.order_by('-open_vuln_count', '-created_at')
    else:
        assets = assets.order_by('-created_at')

    context = {
        'assets': assets,
        'total_assets_count': total_assets_count,
        'subscription': subscription,
        'asset_types': Asset.AssetType.choices,
        'verification_methods': Asset.VerificationMethod.choices,
        'q': q,
        'type_filter': type_filter,
        'status_filter': status_filter,
        'sort_by': sort_by,
    }
    return render(request, 'assets/list.html', context)


@login_required
def asset_detail_view(request, pk):
    asset = get_object_or_404(_get_org_assets(request.user), pk=pk)
    scans = asset.scan_jobs.order_by('-created_at')[:10]
    return render(request, 'assets/detail.html', {
        'asset': asset,
        'scans': scans,
    })


@login_required
def asset_verify_view(request, pk):
    asset = get_object_or_404(_get_org_assets(request.user), pk=pk)
    if request.method == 'POST':
        method = request.POST.get('verification_method')
        if method and method in dict(Asset.VerificationMethod.choices):
            asset.verification_method = method
            asset.save(update_fields=['verification_method'])

        ok, msg = AssetVerifier.verify(asset, user=request.user)
        if ok:
            log_action(
                user=request.user,
                action=AuditLog.Action.VERIFY_ASSET,
                description=f"Verified ownership of {asset.target}",
                organization=asset.organization,
                target_model='Asset',
                target_id=asset.id,
            )
            messages.success(request, _('تم التحقق من ملكية الأصل بنجاح! يمكنك الآن تشغيل الفحص.'))
        else:
            messages.warning(request, f"{_('تعذر التحقق:')} {msg}")
    return redirect('assets:detail', pk=asset.pk)


@login_required
def asset_delete_view(request, pk):
    asset = get_object_or_404(_get_org_assets(request.user), pk=pk)
    if request.method == 'POST':
        if not (request.user.is_org_admin or request.user.is_platform_admin):
            messages.error(request, _('صلاحية مدير المنشأة مطلوبة لحذف الأصول'))
            return redirect('assets:detail', pk=pk)
        asset.is_active = False
        asset.save(update_fields=['is_active'])
        log_action(
            user=request.user,
            action=AuditLog.Action.DELETE,
            description=f"Deactivated asset {asset.name} ({asset.target})",
            organization=asset.organization,
            target_model='Asset',
            target_id=asset.id,
        )
        messages.success(request, _('تم حذف الأصل بنجاح'))
        return redirect('assets:list')
    return redirect('assets:detail', pk=pk)
