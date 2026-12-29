"""
ShieldHub — Tests for SOC / SIEM Log Export (JSONL & CEF) and Multi-Tenant Isolation
"""
import json
import os
from django.test import TestCase, Client
from django.urls import reverse
from apps.accounts.models import User
from apps.organizations.models import Organization
from .models import AuditLog, log_action
from .siem import get_siem_log_path


class SiemExportTests(TestCase):
    def setUp(self):
        self.org_a = Organization.objects.create(name='Org Alpha', slug='org-alpha', contact_email='a@alpha.test')
        self.org_b = Organization.objects.create(name='Org Beta', slug='org-beta', contact_email='b@beta.test')

        self.admin_a = User.objects.create_user(
            email='admin@alpha.test', password='StrongPass123!',
            role='org_admin', organization=self.org_a,
        )
        self.member_a = User.objects.create_user(
            email='member@alpha.test', password='StrongPass123!',
            role='org_member', organization=self.org_a,
        )
        self.admin_b = User.objects.create_user(
            email='admin@beta.test', password='StrongPass123!',
            role='org_admin', organization=self.org_b,
        )

        self.log_a = log_action(
            user=self.admin_a,
            action=AuditLog.Action.SCAN_START,
            description='Alpha started Nmap scan',
            organization=self.org_a,
            ip_address='10.0.0.10',
        )
        self.log_b = log_action(
            user=self.admin_b,
            action=AuditLog.Action.LOGIN_FAILED,
            description='Beta secret login failed',
            organization=self.org_b,
            ip_address='10.0.0.20',
        )
        self.client = Client()

    def test_siem_live_jsonl_file_emitted(self):
        path = get_siem_log_path()
        self.assertTrue(os.path.exists(path))
        with open(path, 'r', encoding='utf-8') as f:
            lines = [ln.strip() for ln in f.readlines() if ln.strip()]
        self.assertGreater(len(lines), 0)
        parsed = json.loads(lines[-1])
        self.assertEqual(parsed['service']['name'], 'ShieldHub')
        self.assertIn('@timestamp', parsed)

    def test_org_admin_jsonl_export_isolated(self):
        self.client.force_login(self.admin_a)
        resp = self.client.get(reverse('audit:siem_export') + '?format=jsonl')
        self.assertEqual(resp.status_code, 200)
        self.assertIn('application/x-ndjson', resp['Content-Type'])
        content = resp.content.decode('utf-8').strip().splitlines()
        self.assertEqual(len(content), 1)
        data = json.loads(content[0])
        self.assertEqual(data['organization']['name'], 'Org Alpha')
        self.assertEqual(data['event']['action'], 'scan_start')
        self.assertNotIn('Beta secret', resp.content.decode('utf-8'))

    def test_org_admin_cef_export_isolated(self):
        self.client.force_login(self.admin_a)
        resp = self.client.get(reverse('audit:siem_export') + '?format=cef')
        self.assertEqual(resp.status_code, 200)
        text = resp.content.decode('utf-8')
        self.assertIn('CEF:0|ShieldHub|SecurityPlatform|2.0|scan_start|', text)
        self.assertIn('cs1=Org Alpha', text)
        self.assertNotIn('Org Beta', text)

    def test_regular_member_blocked_from_siem_export(self):
        self.client.force_login(self.member_a)
        resp = self.client.get(reverse('audit:siem_export') + '?format=jsonl')
        self.assertEqual(resp.status_code, 403)
