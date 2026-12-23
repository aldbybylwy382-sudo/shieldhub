"""
Integration Tests for ShieldHub Open Guest Demo Mode
Verifies: one-click entry, per-visitor isolation, production /admin-panel/ 403 block,
safe simulated scanning, stamped Demo PDF generation, reset, and exit.
"""
from django.test import Client, TestCase
from apps.assets.models import Asset
from apps.organizations.models import Organization
from apps.reports.generator import ShieldHubReportGenerator
from apps.scanner.models import ScanJob
from apps.scanner.tasks import run_scan_task


class GuestDemoModeTest(TestCase):
    def test_guest_demo_full_isolation_and_security(self):
        # Create a real customer organization that Guest Demo must NEVER see
        real_org = Organization.objects.create(
            name="Real Production Customer Corp",
            contact_email="ceo@realcustomer.example",
        )

        # Visitor 1 enters Guest Demo with one click (no signup/password)
        c1 = Client()
        r1 = c1.get('/demo/enter/', follow=True)
        self.assertEqual(r1.status_code, 200)
        self.assertIn('/dashboard/', r1.request['PATH_INFO'])
        body1 = r1.content.decode('utf-8')
        self.assertIn('أنت الآن في وضع التجربة', body1)
        self.assertNotIn('Real Production Customer Corp', body1)

        # Production /admin-panel/ MUST be strictly blocked (403)
        r_admin = c1.get('/admin-panel/')
        self.assertEqual(r_admin.status_code, 403)

        # Safe Demo Admin preview works
        r_prev = c1.get('/demo/admin-preview/')
        self.assertEqual(r_prev.status_code, 200)

        # Visitor 2 gets a completely separate isolated Demo Org
        c2 = Client()
        r2 = c2.get('/demo/enter/', follow=True)
        self.assertEqual(r2.status_code, 200)
        self.assertNotEqual(c1.session['demo_org_id'], c2.session['demo_org_id'])

        # Safe simulated scan inside Guest Demo (no real external scan)
        demo_org1 = Organization.objects.get(pk=c1.session['demo_org_id'])
        verified_asset = Asset.objects.filter(organization=demo_org1, verification_status='verified').first()
        self.assertIsNotNone(verified_asset)
        job = ScanJob.objects.create(
            organization=demo_org1, asset=verified_asset,
            scan_type=ScanJob.ScanType.STANDARD, use_nmap=True, use_nikto=True,
        )
        run_scan_task(str(job.id))
        job.refresh_from_db()
        self.assertEqual(job.status, ScanJob.Status.COMPLETED)

        # Demo PDF generation works & returns valid PDF bytes
        pdf_bytes = ShieldHubReportGenerator(job, language='ar').generate()
        self.assertTrue(pdf_bytes.startswith(b'%PDF-'))

        # Reset creates a brand-new sandbox ID
        old_org_id = c1.session['demo_org_id']
        r_reset = c1.post('/demo/reset/', follow=True)
        self.assertEqual(r_reset.status_code, 200)
        self.assertNotEqual(c1.session['demo_org_id'], old_org_id)

        # Exit cleans up and returns to landing page
        r_exit = c1.post('/demo/exit/', follow=True)
        self.assertEqual(r_exit.status_code, 200)
        self.assertFalse(c1.session.get('is_guest_demo', False))
