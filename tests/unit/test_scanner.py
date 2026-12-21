"""
Unit Tests — Scanner Engine Security Validation
"""
from django.test import TestCase, override_settings
from apps.scanner.engine import is_target_safe, SecurityError


class TargetValidationTest(TestCase):

    @override_settings(SCANNER_BLOCKED_NETWORKS=[
        '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
        '127.0.0.0/8', '169.254.0.0/16',
    ])
    def test_private_ips_blocked(self):
        blocked = [
            '192.168.1.1', '10.0.0.1', '172.16.0.1',
            '127.0.0.1', '169.254.169.254',
        ]
        for ip in blocked:
            safe, reason = is_target_safe(ip)
            self.assertFalse(safe, f"Should block {ip}")

    def test_localhost_blocked(self):
        safe, _ = is_target_safe('localhost')
        self.assertFalse(safe)

    def test_public_ip_allowed(self):
        safe, _ = is_target_safe('8.8.8.8')
        self.assertTrue(safe)

    def test_public_domain_allowed(self):
        safe, _ = is_target_safe('example.com')
        self.assertTrue(safe)

    def test_aws_metadata_blocked(self):
        safe, _ = is_target_safe('169.254.169.254')
        self.assertFalse(safe)

    def test_loopback_blocked(self):
        safe, _ = is_target_safe('127.0.0.1')
        self.assertFalse(safe)


class MultiTenancyTest(TestCase):
    """Test that organizations cannot access each other's data"""

    def setUp(self):
        from apps.accounts.models import User
        from apps.organizations.models import Organization

        self.org1 = Organization.objects.create(name='Org One')
        self.org2 = Organization.objects.create(name='Org Two')

        self.user1 = User.objects.create_user(
            email='user1@org1.com', password='testpass123!',
            first_name='User', last_name='One',
            organization=self.org1, role=User.Role.ORG_ADMIN
        )
        self.user2 = User.objects.create_user(
            email='user2@org2.com', password='testpass123!',
            first_name='User', last_name='Two',
            organization=self.org2, role=User.Role.ORG_ADMIN
        )

    def test_user_belongs_to_correct_org(self):
        self.assertEqual(self.user1.organization, self.org1)
        self.assertEqual(self.user2.organization, self.org2)

    def test_user_cannot_access_other_org(self):
        self.assertFalse(self.user1.belongs_to_org(self.org2))
        self.assertFalse(self.user2.belongs_to_org(self.org1))

    def test_platform_admin_can_access_all(self):
        from apps.accounts.models import User
        admin = User.objects.create_user(
            email='admin@shieldhub.com', password='adminpass123!',
            first_name='Platform', last_name='Admin',
            is_platform_admin=True, role=User.Role.PLATFORM_ADMIN
        )
        self.assertTrue(admin.belongs_to_org(self.org1))
        self.assertTrue(admin.belongs_to_org(self.org2))
