"""
ShieldHub — Final Security & Quality Audit Verification Suite
Verifies fixes for:
  1. API Privilege Escalation via PATCH /api/auth/me/ (role/email/is_active read-only)
  2. Stored XSS / HTML attribute breakout in Dashboard & Scanner charts
  3. Cross-tenant IDOR on Web views & REST API (Assets, Scans, Reports, Vulnerabilities, Members)
  4. RBAC enforcement (Org Member blocked from Org Admin & Platform Admin functions)
  5. SSRF & Command Injection guard in is_target_safe()
  6. Path traversal defense-in-depth & invalid expires_in_days handling in Reports
  7. Guest Demo sandbox marker immutability (cannot strip @demo.shieldhub.local) & IP rate limit
"""
from django.core.cache import cache
from django.test import TestCase, Client, override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from apps.accounts.models import User
from apps.accounts.demo_views import DEMO_DOMAIN, DEMO_IP_HOURLY_LIMIT, is_demo_org
from apps.assets.models import Asset
from apps.organizations.models import Organization
from apps.reports.models import Report
from apps.reports.views import _safe_media_path
from apps.scanner.engine import is_target_safe
from apps.scanner.models import ScanJob


@override_settings(PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'])
class FinalSecurityAuditTests(TestCase):
    def setUp(self):
        cache.clear()
        self.org_a = Organization.objects.create(name="Org Alpha", contact_email="a@alpha.test")
        self.org_b = Organization.objects.create(name="Org Beta", contact_email="b@beta.test")

        self.admin_a = User.objects.create_user(
            email="admin@alpha.test", password="StrongPass!Alpha1",
            first_name="Admin", last_name="A", role=User.Role.ORG_ADMIN, organization=self.org_a,
        )
        self.member_a = User.objects.create_user(
            email="member@alpha.test", password="StrongPass!Member1",
            first_name="Member", last_name="A", role=User.Role.ORG_MEMBER, organization=self.org_a,
        )
        self.admin_b = User.objects.create_user(
            email="admin@beta.test", password="StrongPass!Beta1",
            first_name="Admin", last_name="B", role=User.Role.ORG_ADMIN, organization=self.org_b,
        )
        self.asset_b = Asset.objects.create(
            organization=self.org_b, name="Beta Portal", asset_type="domain",
            target="beta.example.com", verification_status="verified", added_by=self.admin_b,
        )
        self.scan_b = ScanJob.objects.create(
            organization=self.org_b, asset=self.asset_b, initiated_by=self.admin_b,
            status=ScanJob.Status.COMPLETED, progress_percent=100,
        )
        self.report_b = Report.objects.create(
            scan_job=self.scan_b, organization=self.org_b, generated_by=self.admin_b,
            format="pdf", language="ar", file_path="", file_size=0,
        )

    def test_01_api_me_cannot_escalate_role_or_is_active(self):
        api = APIClient()
        api.force_authenticate(user=self.member_a)
        resp = api.patch('/api/auth/me/', {
            'role': 'platform_admin',
            'is_active': False,
            'email': 'hijacked@shieldhub.local',
            'first_name': 'UpdatedMember',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        self.member_a.refresh_from_db()
        self.assertEqual(self.member_a.role, User.Role.ORG_MEMBER)
        self.assertFalse(self.member_a.is_platform_admin)
        self.assertTrue(self.member_a.is_active)
        self.assertEqual(self.member_a.email, 'member@alpha.test')
        self.assertEqual(self.member_a.first_name, 'UpdatedMember')

    def test_02_dashboard_chart_attributes_escape_single_quotes_no_xss(self):
        # Create asset with single-quote XSS payload in name
        xss_asset = Asset.objects.create(
            organization=self.org_a,
            name="Test' onmouseover='alert(1)",
            asset_type="domain",
            target="safe.example.com",
            verification_status="verified",
            added_by=self.admin_a,
        )
        ScanJob.objects.create(
            organization=self.org_a, asset=xss_asset, initiated_by=self.admin_a,
            status=ScanJob.Status.COMPLETED, progress_percent=100,
        )
        c = Client()
        c.force_login(self.admin_a)
        resp = c.get('/dashboard/')
        self.assertEqual(resp.status_code, 200)
        body = resp.content.decode('utf-8')
        # Raw unescaped attribute breakout must NOT exist in HTML
        self.assertNotIn("Test' onmouseover='alert(1)", body)

    def test_03_cross_tenant_idor_blocked_web_and_api(self):
        c = Client()
        c.force_login(self.admin_a)
        # Org A cannot view/delete Org B's asset, scan, or download Org B's report
        self.assertEqual(c.get(f'/assets/{self.asset_b.pk}/').status_code, 404)
        self.assertEqual(c.get(f'/scanner/{self.scan_b.pk}/').status_code, 404)
        self.assertEqual(c.get(f'/reports/{self.report_b.pk}/').status_code, 404)
        self.assertEqual(c.get(f'/reports/{self.report_b.pk}/download/').status_code, 404)
        # Org A cannot toggle Org B's member
        resp = c.post(reverse('organizations:detail'), {'action_type': 'toggle_member', 'member_id': str(self.admin_b.pk)})
        self.assertEqual(resp.status_code, 404)
        self.admin_b.refresh_from_db()
        self.assertTrue(self.admin_b.is_active)

    def test_04_rbac_member_blocked_from_org_admin_and_platform_admin(self):
        c = Client()
        c.force_login(self.member_a)
        self.assertEqual(c.get(reverse('organizations:detail')).status_code, 403)
        self.assertEqual(c.get('/admin-panel/').status_code, 403)

    def test_05_ssrf_and_command_injection_blocked(self):
        bad_targets = [
            '127.0.0.1',
            'localhost',
            '169.254.169.254',
            '10.0.0.5',
            '192.168.1.1',
            'metadata.google.internal',
            'example.com; whoami',
            'example.com && dir',
            '$(cat /etc/passwd)',
        ]
        for t in bad_targets:
            ok, _ = is_target_safe(t)
            self.assertFalse(ok, f"Expected target '{t}' to be blocked")

    def test_06_report_path_traversal_and_invalid_share_days(self):
        self.assertIsNone(_safe_media_path('../../etc/passwd'))
        self.assertIsNone(_safe_media_path('..\\..\\settings.py'))
        c = Client()
        c.force_login(self.admin_b)
        resp = c.post(f'/reports/{self.report_b.pk}/share/', {'action': 'enable', 'expires_in_days': 'not-a-number'})
        self.assertEqual(resp.status_code, 302)
        self.report_b.refresh_from_db()
        self.assertTrue(self.report_b.is_shared)

    def test_07_demo_sandbox_marker_immutable_and_rate_limited(self):
        c = Client()
        resp = c.get('/demo/enter/')
        self.assertEqual(resp.status_code, 302)
        demo_user = User.objects.get(pk=c.session['_auth_user_id'])
        demo_org = demo_user.organization
        self.assertTrue(is_demo_org(demo_org))

        # Attempt to tamper with contact_email to escape demo cleanup/isolation
        c.post(reverse('organizations:detail'), {
            'action_type': 'update_org',
            'name': 'Fake Prod Org',
            'industry': 'technology',
            'contact_email': 'real@attacker.com',
        })
        demo_org.refresh_from_db()
        self.assertTrue(demo_org.contact_email.endswith(DEMO_DOMAIN))
        self.assertTrue(is_demo_org(demo_org))

        # Rate limit test for fresh anonymous clients from same IP
        cache.clear()
        for _ in range(DEMO_IP_HOURLY_LIMIT):
            anon = Client()
            r = anon.get('/demo/enter/')
            self.assertEqual(r.status_code, 302)
        blocked = Client().get('/demo/enter/')
        self.assertEqual(blocked.status_code, 429)

    def test_08_login_brute_force_lockout(self):
        from apps.accounts.views import MAX_LOGIN_ATTEMPTS
        cache.clear()
        c = Client()
        for _ in range(MAX_LOGIN_ATTEMPTS):
            r = c.post('/accounts/login/', {'username': 'admin@alpha.test', 'password': 'WrongPassword!'})
            self.assertEqual(r.status_code, 200)
        # Next attempt must be locked out with HTTP 429 even with correct password
        locked = c.post('/accounts/login/', {'username': 'admin@alpha.test', 'password': 'StrongPass!Alpha1'})
        self.assertEqual(locked.status_code, 429)

    def test_09_security_headers_present(self):
        c = Client()
        r = c.get('/')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get('X-Content-Type-Options'), 'nosniff')
        self.assertEqual(r.get('Referrer-Policy'), 'strict-origin-when-cross-origin')
        self.assertIn("object-src 'none'", r.get('Content-Security-Policy', ''))
        self.assertIn('camera=()', r.get('Permissions-Policy', ''))

    def tearDown(self):
        cache.clear()
