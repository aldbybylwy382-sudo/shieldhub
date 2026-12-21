"""
Integration Smoke Tests — Verify all Web UI routes & OpenAPI/Swagger endpoints render cleanly.
"""
from datetime import timedelta
from django.test import TestCase, Client
from django.utils import timezone
from apps.accounts.models import User
from apps.organizations.models import Organization
from apps.subscriptions.models import Plan, Subscription
from apps.assets.models import Asset


class WebUISmokeTest(TestCase):
    def setUp(self):
        self.client = Client()
        self.plan = Plan.objects.create(
            name='Starter', max_assets=10, max_scans_monthly=30, max_users=5,
            scan_depth_allowed=Plan.ScanDepth.STANDARD, duration_days=365,
        )
        self.org = Organization.objects.create(name='Smoke Test Org')
        Subscription.objects.create(
            organization=self.org, plan=self.plan,
            status=Subscription.Status.ACTIVE,
            expires_at=timezone.now() + timedelta(days=365),
        )
        self.org_admin = User.objects.create_user(
            email='smoke_org@test.com', password='Password123!',
            first_name='Ahmad', last_name='Test',
            role=User.Role.ORG_ADMIN, organization=self.org,
        )
        self.platform_admin = User.objects.create_superuser(
            email='smoke_super@test.com', password='Password123!',
            first_name='Super', last_name='Admin',
        )
        self.asset = Asset.objects.create(
            organization=self.org, name='Smoke Asset', target='example.com',
            verification_status=Asset.VerificationStatus.VERIFIED,
            added_by=self.org_admin,
        )

    def test_public_and_api_docs_pages(self):
        for url in ['/accounts/login/', '/accounts/register/', '/accounts/password-reset/', '/api/schema/', '/api/docs/']:
            resp = self.client.get(url)
            self.assertEqual(resp.status_code, 200, f"Failed on {url}")

    def test_org_admin_pages_render(self):
        self.client.force_login(self.org_admin)
        urls = [
            '/dashboard/',
            '/accounts/profile/',
            '/organizations/',
            '/assets/',
            f'/assets/{self.asset.pk}/',
            '/scanner/',
            '/results/',
            '/reports/',
            '/subscriptions/',
            '/audit/',
        ]
        for url in urls:
            resp = self.client.get(url)
            self.assertEqual(resp.status_code, 200, f"Org admin page failed: {url}")

        # Platform admin pages should be forbidden for org admin
        self.assertEqual(self.client.get('/admin-panel/').status_code, 403)

    def test_platform_admin_pages_render(self):
        self.client.force_login(self.platform_admin)
        for url in ['/admin-panel/', '/admin-panel/orgs/', '/subscriptions/plans/', '/audit/']:
            resp = self.client.get(url)
            self.assertEqual(resp.status_code, 200, f"Platform admin page failed: {url}")
