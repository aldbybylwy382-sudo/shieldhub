"""
ShieldHub — Accounts Views (Login, Register, Profile, Password Reset, Dashboard)
"""
import json
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.core.cache import cache
from django.shortcuts import render, redirect
from django.utils.translation import gettext_lazy as _
from django.utils import translation
from apps.audit.models import log_action, AuditLog
from apps.audit.middleware import AuditLogMiddleware
from .forms import LoginForm, RegisterForm, ProfileForm
from .models import User

MAX_LOGIN_ATTEMPTS = 10
LOGIN_LOCKOUT_SECONDS = 900  # 15 minutes


def _login_throttle_key(request, username: str) -> str:
    ip = AuditLogMiddleware.get_client_ip(request) or 'unknown'
    return f"shieldhub_login_fail:{ip}:{(username or '').strip().lower()}"


def login_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard:index')

    if request.method == 'POST':
        attempted_user = request.POST.get('username', '').strip().lower()
        t_key = _login_throttle_key(request, attempted_user)
        failures = cache.get(t_key, 0)
        if failures >= MAX_LOGIN_ATTEMPTS:
            messages.error(request, _('تم تجاوز عدد محاولات الدخول الفاشلة. يرجى الانتظار 15 دقيقة ثم المحاولة مجدداً.'))
            return render(request, 'accounts/login.html', {'form': LoginForm(request)}, status=429)

        form = LoginForm(request, data=request.POST)
        if form.is_valid():
            cache.delete(t_key)
            user = form.get_user()
            login(request, user)
            translation.activate(user.preferred_language)
            log_action(
                user=user,
                action=AuditLog.Action.LOGIN,
                description="User logged in",
                ip_address=AuditLogMiddleware.get_client_ip(request),
                user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
            )
            next_url = request.POST.get('next') or request.GET.get('next') or '/dashboard/'
            return redirect(next_url)
        else:
            cache.set(t_key, failures + 1, LOGIN_LOCKOUT_SECONDS)
            log_action(
                user=None,
                action=AuditLog.Action.LOGIN_FAILED,
                description=f"Failed login attempt for: {attempted_user}",
                ip_address=AuditLogMiddleware.get_client_ip(request),
            )
    else:
        form = LoginForm(request)

    return render(request, 'accounts/login.html', {'form': form})


def logout_view(request):
    if request.method == 'POST':
        if request.user.is_authenticated:
            log_action(
                user=request.user,
                action=AuditLog.Action.LOGOUT,
                description="User logged out",
            )
        logout(request)
        messages.success(request, _('تم تسجيل الخروج بنجاح'))
    return redirect('accounts:login')


def register_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard:index')

    if request.method == 'POST':
        form = RegisterForm(request.POST)
        if form.is_valid():
            user = form.save()
            from apps.organizations.models import Organization
            from apps.subscriptions.models import Subscription, Plan
            org = Organization.objects.create(
                name=form.cleaned_data['org_name'],
                industry=form.cleaned_data.get('industry') or 'other',
                contact_email=user.email,
            )
            user.organization = org
            user.role = User.Role.ORG_ADMIN
            user.save()

            free_plan = Plan.objects.filter(is_active=True).order_by('price_monthly').first()
            if free_plan:
                from datetime import timedelta
                from django.utils import timezone
                Subscription.objects.create(
                    organization=org,
                    plan=free_plan,
                    status=Subscription.Status.TRIAL,
                    expires_at=timezone.now() + timedelta(days=free_plan.duration_days),
                )

            log_action(
                user=user,
                action=AuditLog.Action.CREATE,
                description=f"New organization registered: {org.name}",
                organization=org,
                target_model='Organization',
                target_id=org.id,
            )

            login(request, user)
            messages.success(request, _('مرحباً بك في ShieldHub! تم إنشاء حسابك بنجاح.'))
            return redirect('dashboard:index')
    else:
        form = RegisterForm()

    return render(request, 'accounts/register.html', {'form': form})


def password_reset_view(request):
    if request.method == 'POST':
        email = request.POST.get('email', '').strip().lower()
        messages.info(
            request,
            _('إذا كان البريد الإلكتروني مسجلاً لدينا، فسيتم إرسال تعليمات إعادة تعيين كلمة المرور.')
        )
        return redirect('accounts:login')
    return render(request, 'accounts/password_reset.html')


@login_required
def profile_view(request):
    if request.method == 'POST':
        form = ProfileForm(request.POST, request.FILES, instance=request.user)
        if form.is_valid():
            user = form.save()
            translation.activate(user.preferred_language)
            messages.success(request, _('تم تحديث الملف الشخصي بنجاح'))
            return redirect('accounts:profile')
    else:
        form = ProfileForm(instance=request.user)
    return render(request, 'accounts/profile.html', {'form': form})


@login_required
def dashboard_view(request):
    from django.db.models import Avg, Count, Q
    from django.db.models.functions import TruncDate
    from apps.scanner.models import ScanJob
    from apps.assets.models import Asset
    from apps.results.models import Vulnerability, SecurityScore

    user = request.user
    org = user.organization

    if org:
        assets_qs = Asset.objects.filter(organization=org, is_active=True)
        scans_qs = ScanJob.objects.filter(organization=org).select_related('asset')
        vulns_qs = Vulnerability.objects.filter(organization=org)
        scores_qs = SecurityScore.objects.filter(organization=org).order_by('-calculated_at')
        activities_qs = AuditLog.objects.filter(organization=org).select_related('user')
        subscription = org.active_subscription
    elif user.is_platform_admin:
        assets_qs = Asset.objects.filter(is_active=True)
        scans_qs = ScanJob.objects.all().select_related('asset')
        vulns_qs = Vulnerability.objects.all()
        scores_qs = SecurityScore.objects.all().order_by('-calculated_at')
        activities_qs = AuditLog.objects.all().select_related('user')
        subscription = None
    else:
        assets_qs = Asset.objects.none()
        scans_qs = ScanJob.objects.none()
        vulns_qs = Vulnerability.objects.none()
        scores_qs = SecurityScore.objects.none()
        activities_qs = AuditLog.objects.none()
        subscription = None

    open_vulns = vulns_qs.filter(status='open')
    vuln_counts = {
        'critical': open_vulns.filter(severity='critical').count(),
        'high': open_vulns.filter(severity='high').count(),
        'medium': open_vulns.filter(severity='medium').count(),
        'low': open_vulns.filter(severity='low').count(),
    }

    cia_counts = {
        'confidentiality': open_vulns.filter(affects_confidentiality=True).count(),
        'integrity': open_vulns.filter(affects_integrity=True).count(),
        'availability': open_vulns.filter(affects_availability=True).count(),
    }

    recent_scores = list(scores_qs[:8])
    recent_scores.reverse()
    trend_labels = [s.calculated_at.strftime('%m/%d') for s in recent_scores]
    trend_scores = [round(s.score, 1) for s in recent_scores]

    avg_score_val = scores_qs.aggregate(avg=Avg('score'))['avg']

    # Top vulnerable assets (real DB data)
    top_assets_qs = (
        assets_qs.annotate(
            open_vuln_total=Count(
                'scan_jobs__vulnerabilities',
                filter=Q(scan_jobs__vulnerabilities__status='open'),
                distinct=True,
            )
        )
        .filter(open_vuln_total__gt=0)
        .order_by('-open_vuln_total')[:5]
    )
    top_assets_data = {
        'labels': [a.name[:24] for a in top_assets_qs],
        'counts': [a.open_vuln_total for a in top_assets_qs],
    }

    # Scans executed over time (grouped by day, last 8 active days)
    scans_by_day = list(
        scans_qs.annotate(day=TruncDate('created_at'))
        .values('day')
        .annotate(total=Count('id'))
        .order_by('-day')[:8]
    )
    scans_by_day.reverse()
    scans_activity_data = {
        'labels': [row['day'].strftime('%m/%d') for row in scans_by_day if row['day']],
        'counts': [row['total'] for row in scans_by_day if row['day']],
    }

    context = {
        'org': org,
        'subscription': subscription,
        'asset_count': assets_qs.count(),
        'verified_assets_count': assets_qs.filter(verification_status__in=['verified', 'manual_approved']).count(),
        'scan_count': scans_qs.count(),
        'active_scans_count': scans_qs.filter(status__in=['pending', 'running']).count(),
        'completed_scans_count': scans_qs.filter(status='completed').count(),
        'failed_scans_count': scans_qs.filter(status='failed').count(),
        'vuln_count': open_vulns.count(),
        'critical_count': vuln_counts['critical'],
        'high_count': vuln_counts['high'],
        'medium_low_count': vuln_counts['medium'] + vuln_counts['low'],
        'avg_score': round(avg_score_val, 1) if avg_score_val is not None else None,
        'recent_scans': scans_qs.order_by('-created_at')[:6],
        'recent_activities': activities_qs.order_by('-timestamp')[:6],
        'latest_score': scores_qs.first(),
        'vuln_counts_json': json.dumps(vuln_counts),
        'cia_counts_json': json.dumps(cia_counts),
        'trend_labels_json': json.dumps(trend_labels),
        'trend_scores_json': json.dumps(trend_scores),
        'top_assets_json': json.dumps(top_assets_data),
        'scans_activity_json': json.dumps(scans_activity_data),
    }
    return render(request, 'dashboard/index.html', context)
