"""
End-to-End Workflow Test
Simulates the complete acceptance criterion:
Register organization -> Add & verify authorized domain -> Launch Nmap + Nikto scan ->
Receive & normalize results -> Calculate Security Score -> Generate AI recommendations ->
Export PDF & JSON reports -> Share report securely -> Download.
"""
import json
from unittest.mock import patch
from django.test import TestCase, override_settings
from rest_framework.test import APIClient
from apps.accounts.models import User
from apps.subscriptions.models import Plan
from apps.scanner.models import ScanJob, RawScanResult
from apps.results.models import Vulnerability, SecurityScore
from apps.reports.models import Report
from tests.unit.test_ai_and_processor import SAMPLE_NMAP_XML, SAMPLE_NIKTO_JSON


class EndToEndWorkflowTest(TestCase):
    def setUp(self):
        self.client = APIClient()
        Plan.objects.create(
            name='Professional', max_assets=50, max_scans_monthly=100,
            max_users=20, scan_depth_allowed=Plan.ScanDepth.ALL,
            duration_days=365, price_monthly=0,
        )

    @override_settings(CELERY_TASK_ALWAYS_EAGER=True, GEMINI_API_KEY='')
    def test_complete_shieldhub_workflow(self):
        # 1. Register a new organization & admin user via API
        reg_resp = self.client.post('/api/auth/register/', {
            'email': 'ceo@e2e-company.com',
            'first_name': 'Khalid',
            'last_name': 'AlMansoor',
            'password': 'E2EStrongPassword!2026',
            'org_name': 'E2E Cybersecurity Co',
            'industry': 'technology',
        }, format='json')
        self.assertEqual(reg_resp.status_code, 201)

        # Authenticate via JWT
        tok_resp = self.client.post('/api/auth/token/', {
            'email': 'ceo@e2e-company.com',
            'password': 'E2EStrongPassword!2026',
        }, format='json')
        self.assertEqual(tok_resp.status_code, 200)
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {tok_resp.data['access']}")

        # 2. Add authorized target domain
        asset_resp = self.client.post('/api/assets/', {
            'name': 'Production Portal',
            'asset_type': 'domain',
            'target': 'example.com',
            'verification_method': 'dns_txt',
        }, format='json')
        self.assertEqual(asset_resp.status_code, 201)
        asset_id = asset_resp.data['id']
        token = asset_resp.data['verification_token']

        # 3. Verify ownership (mocking nslookup returning TXT record)
        with patch('apps.assets.verifier.subprocess.run') as mock_dns:
            mock_dns.return_value.stdout = f'example.com text = "shieldhub-verify={token}"'
            mock_dns.return_value.stderr = ''
            ver_resp = self.client.post(f'/api/assets/{asset_id}/verify/', {}, format='json')
            self.assertEqual(ver_resp.status_code, 200)
            self.assertTrue(ver_resp.data['verified'])

        # 4. Run Standard Scan (Nmap + Nikto) with real parsers on sample outputs
        from apps.scanner.engine import NmapScanner, NiktoScanner
        nmap_parsed = NmapScanner()._parse_xml(SAMPLE_NMAP_XML)
        nikto_parsed = NiktoScanner()._parse_output(SAMPLE_NIKTO_JSON, port=80)

        with patch('apps.scanner.engine.NmapScanner.scan', return_value={'raw': SAMPLE_NMAP_XML, 'parsed': nmap_parsed}), \
             patch('apps.scanner.engine.NiktoScanner.scan', return_value={'raw': SAMPLE_NIKTO_JSON, 'parsed': nikto_parsed}):
            scan_resp = self.client.post('/api/scanner/jobs/', {
                'asset': asset_id,
                'scan_type': 'standard',
                'use_nmap': True,
                'use_nikto': True,
            }, format='json')
            self.assertEqual(scan_resp.status_code, 201)
            scan_id = scan_resp.data['id']

        # 5. Verify ScanJob Completed, RawResults preserved, Vulnerabilities & SecurityScore created
        job = ScanJob.objects.get(id=scan_id)
        self.assertEqual(job.status, ScanJob.Status.COMPLETED)
        self.assertEqual(RawScanResult.objects.filter(scan_job=job).count(), 2)
        self.assertTrue(Vulnerability.objects.filter(scan_job=job).exists())
        score_obj = SecurityScore.objects.get(scan_job=job)
        self.assertGreaterEqual(score_obj.score, 0)
        self.assertLessEqual(score_obj.score, 100)
        self.assertTrue(len(score_obj.executive_summary_ar) > 20)

        # 6. Export Arabic PDF Report & English JSON Report
        pdf_resp = self.client.post('/api/reports/', {
            'scan_job': scan_id,
            'format': 'pdf',
            'language': 'ar',
        }, format='json')
        self.assertEqual(pdf_resp.status_code, 201)
        pdf_id = pdf_resp.data['id']

        dl_pdf = self.client.get(f'/api/reports/{pdf_id}/download/')
        self.assertEqual(dl_pdf.status_code, 200)
        self.assertTrue(dl_pdf.content.startswith(b'%PDF'))

        json_resp = self.client.post('/api/reports/', {
            'scan_job': scan_id,
            'format': 'json',
            'language': 'en',
        }, format='json')
        self.assertEqual(json_resp.status_code, 201)
        dl_json = self.client.get(f"/api/reports/{json_resp.data['id']}/download/")
        self.assertEqual(dl_json.status_code, 200)
        parsed_json = json.loads(dl_json.content.decode('utf-8'))
        self.assertEqual(parsed_json['organization']['name'], 'E2E Cybersecurity Co')
        self.assertEqual(parsed_json['asset']['target'], 'example.com')
        self.assertTrue(len(parsed_json['vulnerabilities']) > 0)

        # 7. Enable Secure Sharing and test public shared report page
        share_resp = self.client.post(f'/api/reports/{pdf_id}/share/', {
            'enable': True,
            'expires_in_days': 7,
        }, format='json')
        self.assertEqual(share_resp.status_code, 200)
        self.assertTrue(share_resp.data['is_share_valid'])
        share_url = share_resp.data['share_url']

        # Anonymous client accesses shared report
        anon_client = APIClient()
        shared_page = anon_client.get(share_url)
        self.assertEqual(shared_page.status_code, 200)
        self.assertContains(shared_page, 'E2E Cybersecurity Co')
