"""
ShieldHub — Organizations & Platform Admin Web Views
"""
from datetime import timedelta
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.shortcuts import render, redirect, get_object_or_404
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from apps.accounts.models import User
from apps.accounts.permissions import org_admin_required, platform_admin_required
from apps.ai_engine.engine import AIEngine
from apps.assets.models import Asset
from apps.scanner.models import ScanJob
from apps.subscriptions.models import Plan, Subscription
from apps.audit.models import log_action, AuditLog
from .models import Organization


@login_required
@org_admin_required
def org_detail_view(request):
    org = request.user.organization
    if not org:
        messages.info(request, _('حسابك غير مرتبط بمنشأة محددة'))
        return redirect('dashboard:index')

    if request.method == 'POST':
        action_type = request.POST.get('action_type', 'update_org')

        if action_type == 'update_org':
            from apps.accounts.demo_views import is_demo_org
            org.name = request.POST.get('name', org.name).strip()
            org.industry = request.POST.get('industry', org.industry)
            org.website = request.POST.get('website', '').strip()
            org.country = request.POST.get('country', '').strip()
            # Never allow Guest Demo sessions to strip their @demo.shieldhub.local isolation marker
            if not (request.session.get('is_guest_demo') or is_demo_org(org)):
                org.contact_email = request.POST.get('contact_email', '').strip()
            org.save()
            log_action(
                user=request.user,
                action=AuditLog.Action.UPDATE,
                description=f"Updated organization profile: {org.name}",
                organization=org,
                target_model='Organization',
                target_id=org.id,
            )
            messages.success(request, _('تم تحديث بيانات المنشأة بنجاح'))
            return redirect('organizations:detail')

        elif action_type == 'add_member':
            sub = org.active_subscription
            if sub and sub.plan.max_users != -1:
                if org.members.filter(is_active=True).count() >= sub.plan.max_users:
                    messages.error(request, _('تم الوصول للحد الأقصى للمستخدمين في باقتك الحالية'))
                    return redirect('organizations:detail')

            email = request.POST.get('email', '').strip().lower()
            first_name = request.POST.get('first_name', '').strip()
            last_name = request.POST.get('last_name', '').strip()
            password = request.POST.get('password', '')
            role = request.POST.get('role', User.Role.ORG_MEMBER)
            if role == User.Role.PLATFORM_ADMIN:
                role = User.Role.ORG_MEMBER

            if User.objects.filter(email=email).exists():
                messages.error(request, _('البريد الإلكتروني مسجل مسبقاً'))
            elif len(password) < 8:
                messages.error(request, _('كلمة المرور يجب أن تكون 8 أحرف على الأقل'))
            else:
                member = User.objects.create_user(
                    email=email,
                    password=password,
                    first_name=first_name,
                    last_name=last_name,
                    role=role,
                    organization=org,
                )
                log_action(
                    user=request.user,
                    action=AuditLog.Action.CREATE,
                    description=f"Added member {member.email} ({member.role})",
                    organization=org,
                    target_model='User',
                    target_id=member.id,
                )
                messages.success(request, _('تمت إضافة العضو بنجاح'))
            return redirect('organizations:detail')

        elif action_type == 'toggle_member':
            member_id = request.POST.get('member_id')
            member = get_object_or_404(User, pk=member_id, organization=org)
            if member.pk != request.user.pk:
                member.is_active = not member.is_active
                member.save(update_fields=['is_active'])
                messages.success(request, _('تم تحديث حالة العضو'))
            return redirect('organizations:detail')

    members = org.members.all().order_by('-date_joined')
    return render(request, 'organizations/detail.html', {
        'org': org,
        'members': members,
        'industries': Organization.Industry.choices,
    })


@login_required
@platform_admin_required
def admin_dashboard_view(request):
    import os
    import shutil
    from django.conf import settings

    ai_status = AIEngine().status()
    nmap_cfg = getattr(settings, 'NMAP_PATH', 'nmap')
    nikto_cfg = getattr(settings, 'NIKTO_PATH', 'nikto')
    nmap_ready = bool(os.path.exists(nmap_cfg) or shutil.which(nmap_cfg))
    nikto_ready = bool(os.path.exists(nikto_cfg) or shutil.which(nikto_cfg))

    orgs = Organization.objects.all().order_by('-created_at')[:10]
    pending_assets = Asset.objects.filter(
        is_active=True, verification_status=Asset.VerificationStatus.PENDING
    ).select_related('organization')[:10]
    recent_scans = ScanJob.objects.select_related('asset', 'organization').order_by('-created_at')[:10]

    from django.db.models import Sum
    from apps.subscriptions.models import DemoRequest, Invoice, SupportTicket

    active_subs = Subscription.objects.filter(is_active=True, status=Subscription.Status.ACTIVE).count()
    trial_subs = Subscription.objects.filter(is_active=True, status=Subscription.Status.TRIAL).count()
    expired_subs = Subscription.objects.filter(status__in=[Subscription.Status.EXPIRED, Subscription.Status.SUSPENDED, Subscription.Status.CANCELLED]).count()
    paid_revenue = Invoice.objects.filter(status=Invoice.Status.PAID).aggregate(total=Sum('amount'))['total'] or 0
    new_leads_count = DemoRequest.objects.filter(status=DemoRequest.Status.NEW).count()
    open_tickets_count = SupportTicket.objects.filter(status__in=[SupportTicket.Status.OPEN, SupportTicket.Status.IN_PROGRESS]).count()
    failed_scans_count = ScanJob.objects.filter(status='failed').count()

    return render(request, 'admin_panel/dashboard.html', {
        'ai_status': ai_status,
        'nmap_ready': nmap_ready,
        'nikto_ready': nikto_ready,
        'total_orgs': Organization.objects.count(),
        'total_users': User.objects.count(),
        'total_assets': Asset.objects.filter(is_active=True).count(),
        'total_scans': ScanJob.objects.count(),
        'active_subs': active_subs,
        'trial_subs': trial_subs,
        'expired_subs': expired_subs,
        'paid_revenue': paid_revenue,
        'new_leads_count': new_leads_count,
        'open_tickets_count': open_tickets_count,
        'failed_scans_count': failed_scans_count,
        'orgs': orgs,
        'pending_assets': pending_assets,
        'recent_scans': recent_scans,
    })


@login_required
@platform_admin_required
def admin_orgs_view(request):
    if request.method == 'POST':
        action_type = request.POST.get('action_type')
        if action_type == 'assign_plan':
            org = get_object_or_404(Organization, pk=request.POST.get('org_id'))
            plan = get_object_or_404(Plan, pk=request.POST.get('plan_id'))
            org.subscriptions.filter(is_active=True).update(is_active=False)
            Subscription.objects.create(
                organization=org,
                plan=plan,
                status=Subscription.Status.ACTIVE,
                expires_at=timezone.now() + timedelta(days=plan.duration_days),
                assigned_by=request.user,
            )
            log_action(
                user=request.user,
                action=AuditLog.Action.ADMIN_ACTION,
                description=f"Platform Admin assigned plan {plan.name} to {org.name}",
                organization=org,
            )
            messages.success(request, _('تم تحديث باقة المنشأة بنجاح'))
            return redirect('admin_panel:orgs')

        elif action_type == 'toggle_org':
            org = get_object_or_404(Organization, pk=request.POST.get('org_id'))
            org.is_active = not org.is_active
            org.save(update_fields=['is_active'])
            messages.success(request, _('تم تحديث حالة المنشأة'))
            return redirect('admin_panel:orgs')

        elif action_type == 'approve_asset':
            asset = get_object_or_404(Asset, pk=request.POST.get('asset_id'))
            asset.verification_status = Asset.VerificationStatus.MANUAL_APPROVED
            asset.verification_method = Asset.VerificationMethod.MANUAL
            asset.verified_at = timezone.now()
            asset.verified_by = request.user
            asset.save()
            log_action(
                user=request.user,
                action=AuditLog.Action.VERIFY_ASSET,
                description=f"Platform Admin manually approved asset {asset.target}",
                organization=asset.organization,
            )
            messages.success(request, _('تم اعتماد ملكية الأصل يدوياً'))
            return redirect('admin_panel:dashboard')

    orgs = Organization.objects.all().order_by('-created_at')
    plans = Plan.objects.filter(is_active=True)
    return render(request, 'admin_panel/orgs.html', {
        'orgs': orgs,
        'plans': plans,
    })
