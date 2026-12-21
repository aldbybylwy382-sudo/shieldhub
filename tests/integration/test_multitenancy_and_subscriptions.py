"""
Integration Tests — Authentication, RBAC, Multi-Tenancy Isolation,
Subscription Limit Enforcement, Ownership Verification, and Backup/Restore.
"""
import tempfile
from datetime import timedelta
from pathlib import Path
from django.core.management import call_command
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient
from apps.accounts.models import User
from apps.organizations.models import Organization
from apps.assets.models import Asset
from apps.scanner.models import ScanJob
from apps.subscriptions.models import Plan, Subscription


class MultiTenancyAndSubscriptionIntegrationTest(TestCase):
    def setUp(self):
        self.client_a = APIClient()
        self.client_b = APIClient()
        self.client_admin = APIClient()

        self.free_plan = Plan.objects.create(
            name='Free', max_assets=1, max_scans_monthly=1, max_users=2,
            scan_depth_allowed=Plan.ScanDepth.QUICK, duration_days=30,
        )

        self.org_a = Organization.objects.create(name='Alpha Corp')
        self.org_b = Organization.objects.create(name='Beta Corp')

        Subscription.objects.create(
            organization=self.org_a, plan=self.free_plan,
            status=Subscription.Status.ACTIVE,
            expires_at=timezone.now() + timedelta(days=30),
        )
        Subscription.objects.create(
            organization=self.org_b, plan=self.free_plan,
            status=Subscription.Status.ACTIVE,
            expires_at=timezone.now() + timedelta(days=30),
        )

        self.user_a_admin = User.objects.create_user(
            email='admin@alpha.com', password='StrongPassword123!',
            first_name='Ali', last_name='Alpha',
            role=User.Role.ORG_ADMIN, organization=self.org_a,
        )
        self.user_a_member = User.objects.create_user(
            email='member@alpha.com', password='StrongPassword123!',
            first_name='Omar', last_name='Alpha',
            role=User.Role.ORG_MEMBER, organization=self.org_a,
        )
        self.user_b_admin = User.objects.create_user(
            email='admin@beta.com', password='StrongPassword123!',
            first_name='Sara', last_name='Beta',
            role=User.Role.ORG_ADMIN, organization=self.org_b,
        )
        self.platform_admin = User.objects.create_superuser(
            email='super@shieldhub.com', password='StrongPassword123!',
            first_name='Platform', last_name='Admin',
        )

        self.asset_a = Asset.objects.create(
            organization=self.org_a, name='Alpha Site', target='alpha-example.com',
            verification_status=Asset.VerificationStatus.VERIFIED,
            added_by=self.user_a_admin,
        )
        self.asset_b_unverified = Asset.objects.create(
            organization=self.org_b, name='Beta Site', target='beta-example.com',
            verification_status=Asset.VerificationStatus.PENDING,
            added_by=self.user_b_admin,
        )

    def test_jwt_login_and_rbac(self):
        resp = self.client_a.post('/api/auth/token/', {
            'email': 'admin@alpha.com',
            'password': 'StrongPassword123!',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        self.assertIn('access', resp.data)

        # Org Member cannot add new org members (requires Org Admin)
        self.client_a.force_authenticate(user=self.user_a_member)
        resp_member = self.client_a.post('/api/auth/members/', {
            'email': 'new@alpha.com', 'first_name': 'New', 'last_name': 'User',
            'password': 'StrongPassword123!', 'role': 'org_member',
        }, format='json')
        self.assertEqual(resp_member.status_code, 403)

    def test_strict_tenant_isolation(self):
        # User B cannot list or access Org A's asset via API
        self.client_b.force_authenticate(user=self.user_b_admin)
        list_resp = self.client_b.get('/api/assets/')
        self.assertEqual(list_resp.status_code, 200)
        ids = [item['id'] for item in list_resp.data['results']]
        self.assertNotIn(str(self.asset_a.id), ids)
        self.assertIn(str(self.asset_b_unverified.id), ids)

        detail_resp = self.client_b.get(f'/api/assets/{self.asset_a.id}/')
        self.assertEqual(detail_resp.status_code, 404)

        # User B cannot scan Org A's asset
        scan_resp = self.client_b.post('/api/scanner/jobs/', {
            'asset': str(self.asset_a.id),
            'scan_type': 'quick',
        }, format='json')
        self.assertIn(scan_resp.status_code, [400, 403])

    def test_subscription_limits_enforced_on_backend(self):
        self.client_a.force_authenticate(user=self.user_a_admin)

        # Org A already has 1 asset (max_assets=1 on Free plan) -> 2nd must fail with 403
        resp = self.client_a.post('/api/assets/', {
            'name': 'Second Asset',
            'asset_type': 'domain',
            'target': 'second-alpha.com',
        }, format='json')
        self.assertEqual(resp.status_code, 403)

        # Free plan only allows 'quick' scan -> 'comprehensive' must fail with 403
        resp_depth = self.client_a.post('/api/scanner/jobs/', {
            'asset': str(self.asset_a.id),
            'scan_type': 'comprehensive',
        }, format='json')
        self.assertEqual(resp_depth.status_code, 403)

    def test_unverified_asset_cannot_be_scanned(self):
        self.client_b.force_authenticate(user=self.user_b_admin)
        resp = self.client_b.post('/api/scanner/jobs/', {
            'asset': str(self.asset_b_unverified.id),
            'scan_type': 'quick',
        }, format='json')
        self.assertEqual(resp.status_code, 403)

    def test_blocked_internal_ip_rejected_at_asset_creation(self):
        # Upgrade Org A temporarily so asset limit isn't hit
        self.free_plan.max_assets = 10
        self.free_plan.save()

        self.client_a.force_authenticate(user=self.user_a_admin)
        for bad_target in ['127.0.0.1', '192.168.1.1', '10.0.0.1', '169.254.169.254']:
            resp = self.client_a.post('/api/assets/', {
                'name': 'Internal',
                'asset_type': 'ip',
                'target': bad_target,
            }, format='json')
            self.assertEqual(resp.status_code, 400, f"Should reject {bad_target}")

    def test_platform_admin_can_see_all_organizations(self):
        self.client_admin.force_authenticate(user=self.platform_admin)
        resp = self.client_admin.get('/api/organizations/')
        self.assertEqual(resp.status_code, 200)
        names = [o['name'] for o in resp.data['results']]
        self.assertIn('Alpha Corp', names)
        self.assertIn('Beta Corp', names)


class BackupAndRestoreTest(TestCase):
    def test_sqlite_backup_and_restore(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            dummy_db = Path(tmpdir) / 'test_db.sqlite3'
            dummy_db.write_bytes(b'SQLITE_DUMMY_DATA_V1')
            backup_file = Path(tmpdir) / 'backup.sqlite3'

            with self.settings(DATABASES={'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': dummy_db}}):
                call_command('db_backup', 'backup', file=str(backup_file))
                self.assertTrue(backup_file.exists())
                self.assertEqual(backup_file.read_bytes(), b'SQLITE_DUMMY_DATA_V1')

                # Modify DB and restore
                dummy_db.write_bytes(b'CORRUPTED')
                call_command('db_backup', 'restore', file=str(backup_file))
                self.assertEqual(dummy_db.read_bytes(), b'SQLITE_DUMMY_DATA_V1')
