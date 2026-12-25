"""
ShieldHub — Isolated Per-Visitor Guest Demo Mode
Every visitor gets a private temporary Demo Organization & User completely isolated
from real customer organizations and blocked from production /admin-panel/.
"""
import secrets
from datetime import timedelta
from django.contrib import messages
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required
from django.core.cache import cache
from django.http import HttpResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django.views.decorators.http import require_POST


DEMO_DOMAIN = '@demo.shieldhub.local'
DEMO_MAX_ACTIVE_ORGS = 60
DEMO_IP_HOURLY_LIMIT = 20


def is_demo_org(org) -> bool:
    return bool(org and getattr(org, 'contact_email', '').endswith(DEMO_DOMAIN))


def cleanup_expired_demos(max_age_hours: int = 2):
    """Delete expired temporary guest demo orgs and enforce global cap so DB stays clean."""
    from apps.organizations.models import Organization
    cutoff = timezone.now() - timedelta(hours=max_age_hours)
    Organization.objects.filter(
        contact_email__endswith=DEMO_DOMAIN,
        created_at__lt=cutoff,
    ).delete()
    # Enforce hard ceiling on active demo orgs to prevent resource exhaustion
    excess_ids = list(
        Organization.objects.filter(contact_email__endswith=DEMO_DOMAIN)
        .order_by('-created_at')
        .values_list('id', flat=True)[DEMO_MAX_ACTIVE_ORGS:]
    )
    if excess_ids:
        Organization.objects.filter(id__in=excess_ids).delete()


def _demo_rate_limited(request) -> bool:
    xff = request.META.get('HTTP_X_FORWARDED_FOR', '')
    ip = (xff.split(',')[0].strip() if xff else request.META.get('REMOTE_ADDR', 'unknown')) or 'unknown'
    key = f"shieldhub_demo_rl:{ip}"
    count = cache.get(key, 0)
    if count >= DEMO_IP_HOURLY_LIMIT:
        return True
    cache.set(key, count + 1, 3600)
    return False


def _create_isolated_demo_sandbox(request):
    from apps.accounts.models import User
    from apps.assets.models import Asset
    from apps.audit.models import AuditLog, log_action
    from apps.organizations.models import Organization
    from apps.results.models import SecurityScore, Vulnerability
    from apps.scanner.models import ScanJob
    from apps.subscriptions.models import Plan, Subscription

    cleanup_expired_demos()

    sid = secrets.token_hex(3)
    org = Organization.objects.create(
        name=f"منشأة تجريبية #{sid.upper()} [DEMO]",
        industry='technology',
        contact_email=f"guest-{sid}{DEMO_DOMAIN}",
    )

    guest_user = User.objects.create_user(
        email=f"guest-{sid}{DEMO_DOMAIN}",
        password=secrets.token_urlsafe(18),
        first_name="زائر",
        last_name=f"تجريبي #{sid.upper()}",
        role=User.Role.ORG_ADMIN,
        organization=org,
        preferred_language='ar',
    )
    User.objects.create_user(
        email=f"member-{sid}{DEMO_DOMAIN}",
        password=secrets.token_urlsafe(18),
        first_name="عضو",
        last_name="تجريبي [DEMO]",
        role=User.Role.ORG_MEMBER,
        organization=org,
        preferred_language='ar',
    )

    # Demo subscription with fair resource caps
    plan = Plan.objects.filter(is_active=True, name__icontains='Professional').first() or Plan.objects.filter(is_active=True).first()
    if not plan:
        plan = Plan.objects.create(
            name='Demo Plan', name_ar='باقة التجربة [DEMO]',
            max_assets=5, max_scans_monthly=5, scan_depth_allowed=Plan.ScanDepth.ALL,
            max_users=5, duration_days=7,
        )
    Subscription.objects.create(
        organization=org,
        plan=plan,
        status=Subscription.Status.TRIAL,
        expires_at=timezone.now() + timedelta(days=7),
    )

    # Demo Assets (1 verified ready to scan, 1 pending so guest can test verification)
    asset1 = Asset.objects.create(
        organization=org,
        name="البوابة الإلكترونية التجريبية [DEMO]",
        asset_type=Asset.AssetType.WEB_APP,
        target="portal-demo.shieldhub.example",
        verification_method=Asset.VerificationMethod.MANUAL,
        verification_status=Asset.VerificationStatus.VERIFIED,
        verified_at=timezone.now() - timedelta(days=3),
        added_by=guest_user,
        description="أصل تجريبي مصرح به داخل بيئة Demo لتجربة الفحص والتقارير.",
    )
    Asset.objects.create(
        organization=org,
        name="واجهة البرمجة التجريبية [DEMO]",
        asset_type=Asset.AssetType.DOMAIN,
        target="api-demo.shieldhub.example",
        verification_method=Asset.VerificationMethod.MANUAL,
        verification_status=Asset.VerificationStatus.PENDING,
        added_by=guest_user,
        description="أصل تجريبي بانتظار التحقق لتجربة خطوة إثبات الملكية.",
    )

    # Historical Demo Scan 1 (Baseline 55.0)
    now = timezone.now()
    scan1 = ScanJob.objects.create(
        organization=org, asset=asset1, initiated_by=guest_user,
        scan_type=ScanJob.ScanType.COMPREHENSIVE, use_nmap=True, use_nikto=True,
        status=ScanJob.Status.COMPLETED, progress_percent=100,
        current_step='Completed [DEMO Simulation]',
        started_at=now - timedelta(days=5), completed_at=now - timedelta(days=5) + timedelta(minutes=6),
    )
    SecurityScore.objects.create(
        scan_job=scan1, organization=org, asset=asset1, score=55.0, category='warning',
        critical_count=1, high_count=2, medium_count=4, low_count=3, total_vulnerabilities=10,
        executive_summary_ar="[بيانات تجريبية Demo] فحص أولي مرجعي أظهر درجة أمان 55.0 من 100 (تحذير) قبل معالجة الثغرات الحرجة.",
        executive_summary_en="[Demo Data] Initial baseline scan achieved 55.0 / 100 (Warning) prior to remediation.",
        ai_engine_used='fallback',
    )

    # Historical Demo Scan 2 (Post-remediation 89.8 with 3 Demo Vulnerabilities)
    scan2 = ScanJob.objects.create(
        organization=org, asset=asset1, initiated_by=guest_user,
        scan_type=ScanJob.ScanType.STANDARD, use_nmap=True, use_nikto=True,
        status=ScanJob.Status.COMPLETED, progress_percent=100,
        current_step='Completed [DEMO Simulation]',
        started_at=now - timedelta(days=1), completed_at=now - timedelta(days=1) + timedelta(minutes=4),
    )
    demo_vulns = [
        ("غياب ترويسة الأمان CSP [DEMO]", "Missing Content-Security-Policy Header [DEMO]", "medium", "nikto", 443, True, False, False, 1,
         "ترويسة CSP غير مفعلة على خادم الويب التجريبي.", "1. أضف ترويسة Content-Security-Policy في إعدادات خادم الويب.\n2. اختبر السياسة قبل التفعيل الصارم."),
        ("غياب ترويسة X-Frame-Options [DEMO]", "Missing X-Frame-Options Header [DEMO]", "medium", "nikto", 443, True, True, False, 2,
         "قد يسمح غياب هذه الترويسة بهجمات Clickjacking.", "1. أضف X-Frame-Options: DENY أو SAMEORIGIN في الخادم."),
        ("كشف إصدار خادم الويب في الترويسة [DEMO]", "Web Server Version Disclosure [DEMO]", "low", "nmap", 80, False, False, True, 3,
         "يعرض الخادم رقم الإصدار في ترويسة Server.", "1. فعّل ServerTokens Prod وأخفِ رقم الإصدار في الترويسات."),
    ]
    for title_ar, title_en, sev, src, port, c, i, a, prio, desc_ar, rec_ar in demo_vulns:
        Vulnerability.objects.create(
            scan_job=scan2, organization=org,
            title=title_en, title_ar=title_ar,
            description=desc_ar, description_ar=desc_ar,
            severity=sev, source=src, affected_port=port,
            affects_confidentiality=c, affects_integrity=i, affects_availability=a,
            ai_priority=prio, ai_explanation_ar=desc_ar, ai_recommendation_ar=rec_ar,
            ai_source='fallback', status=Vulnerability.Status.OPEN,
        )
    SecurityScore.objects.create(
        scan_job=scan2, organization=org, asset=asset1, score=89.8, category='excellent',
        critical_count=0, high_count=0, medium_count=2, low_count=1, total_vulnerabilities=3,
        previous_score=55.0, score_change=34.8,
        executive_summary_ar="[بيانات تجريبية Demo] تحسّنت درجة الأمان إلى 89.8 من 100 (+34.8 عن الفحص السابق) بعد إغلاق الثغرات الحرجة.",
        executive_summary_en="[Demo Data] Security Score improved to 89.8 / 100 (+34.8 vs previous scan).",
        ai_engine_used='fallback',
    )

    log_action(
        user=guest_user,
        action=AuditLog.Action.LOGIN,
        description="Guest visitor entered isolated ShieldHub Demo Mode",
        organization=org,
    )

    login(request, guest_user)
    request.session['is_guest_demo'] = True
    request.session['demo_org_id'] = str(org.id)
    request.session.set_expiry(7200)  # 2 hours max
    return guest_user


def demo_enter_view(request):
    """One-click entry into isolated Guest Demo Mode without signup or password."""
    if request.user.is_authenticated and request.session.get('is_guest_demo'):
        return redirect('dashboard:index')
    if _demo_rate_limited(request):
        return HttpResponse(
            'تم تجاوز الحد المسموح به لإنشاء جلسات التجربة مؤقتاً. يرجى المحاولة لاحقاً.',
            status=429,
            content_type='text/plain; charset=utf-8',
        )
    if request.user.is_authenticated and not request.session.get('is_guest_demo'):
        logout(request)
    _create_isolated_demo_sandbox(request)
    messages.info(request, _('مرحباً بك في وضع التجربة المفتوح! جميع البيانات والفحوصات هنا تجريبية ومعزولة تماماً لجلستك.'))
    return redirect('dashboard:index')


@require_POST
def demo_reset_view(request):
    """Wipe and re-seed the visitor's private Demo sandbox cleanly."""
    from apps.organizations.models import Organization
    if request.session.get('is_guest_demo') and request.user.is_authenticated:
        org = request.user.organization
        logout(request)
        if is_demo_org(org):
            Organization.objects.filter(pk=org.pk).delete()
    _create_isolated_demo_sandbox(request)
    messages.success(request, _('تمت إعادة ضبط بيئة التجربة بنجاح!'))
    return redirect('dashboard:index')


@require_POST
def demo_exit_view(request):
    """Exit Guest Demo Mode cleanly and return to the public landing page."""
    from apps.organizations.models import Organization
    if request.session.get('is_guest_demo') and request.user.is_authenticated:
        org = request.user.organization
        logout(request)
        if is_demo_org(org):
            Organization.objects.filter(pk=org.pk).delete()
    request.session.pop('is_guest_demo', None)
    request.session.pop('demo_org_id', None)
    return redirect('landing')


@login_required
def demo_admin_preview_view(request):
    """Safe, read-only Demo preview of Platform Admin showing ONLY this guest's isolated sandbox."""
    if not request.session.get('is_guest_demo'):
        return redirect('dashboard:index')
    org = request.user.organization
    from apps.assets.models import Asset
    from apps.scanner.models import ScanJob
    from apps.results.models import Vulnerability

    return render(request, 'demo/admin_preview.html', {
        'demo_org': org,
        'demo_users_count': org.members.count() if org else 0,
        'demo_assets_count': Asset.objects.filter(organization=org, is_active=True).count() if org else 0,
        'demo_scans_count': ScanJob.objects.filter(organization=org).count() if org else 0,
        'demo_vulns_count': Vulnerability.objects.filter(organization=org, status='open').count() if org else 0,
    })
