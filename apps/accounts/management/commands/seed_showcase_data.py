"""
Seeds realistic academic showcase assessments (including Table 4-4 benchmark & score comparison)
for local demonstration while preserving any real Nmap/Nikto scans.
Refuses to run when DEBUG=False unless --force is passed.
"""
from datetime import timedelta
from pathlib import Path
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone
from apps.accounts.models import User
from apps.organizations.models import Organization
from apps.assets.models import Asset
from apps.scanner.models import ScanJob
from apps.results.models import Vulnerability, SecurityScore
from apps.ai_engine.engine import AIEngine
from apps.reports.models import Report
from apps.reports.generator import ShieldHubReportGenerator
from apps.audit.models import log_action, AuditLog


class Command(BaseCommand):
    help = 'Seeds rich showcase scans, Table 4-4 benchmark, and reports for demo organizations'

    def add_arguments(self, parser):
        parser.add_argument('--force', action='store_true')

    def handle(self, *args, **options):
        if not settings.DEBUG and not options['force']:
            raise CommandError("Refusing to seed showcase data when DEBUG=False without --force.")

        org1 = Organization.objects.filter(name='شركة النخبة للتقنية').first()
        user1 = User.objects.filter(email='admin@elite-tech.demo').first()
        org2 = Organization.objects.filter(name='مؤسسة الأفق التجارية').first()
        user2 = User.objects.filter(email='admin@horizon-retail.demo').first()

        if not (org1 and user1 and org2 and user2):
            raise CommandError("Run create_platform_admin --with-demo first.")

        ai = AIEngine()

        # ── Org 1: Academic Table 4-4 Showcase Asset (Score 55.0 -> 81.2) ─────
        asset1, created = Asset.objects.get_or_create(
            organization=org1,
            target='erp-demo.elite-tech.example',
            defaults={
                'name': 'بوابة النظام المالي (مثال جدول 4-4)',
                'asset_type': Asset.AssetType.WEB_APP,
                'description': 'نموذج تطبيقي مطابق لجدول (4-4) في وثيقة المشروع الأكاديمية لإثبات معادلة درجة الأمان والمقارنة التاريخية.',
                'verification_status': Asset.VerificationStatus.MANUAL_APPROVED,
                'verification_method': Asset.VerificationMethod.MANUAL,
                'verified_at': timezone.now() - timedelta(days=10),
                'added_by': user1,
            }
        )

        if not ScanJob.objects.filter(asset=asset1).exists():
            # Historical Scan 1 (Exact Table 4-4 -> Score 55.0 Warning)
            t1 = timezone.now() - timedelta(days=7)
            job1 = ScanJob.objects.create(
                organization=org1, asset=asset1, initiated_by=user1,
                scan_type=ScanJob.ScanType.COMPREHENSIVE,
                status=ScanJob.Status.COMPLETED,
                use_nmap=True, use_nikto=True,
                nmap_flags='-sV -sC --script vuln -p- -T3 --open',
                nikto_flags='-Tuning 1234567890abcde -timeout 60',
                started_at=t1, completed_at=t1 + timedelta(minutes=12),
                progress_percent=100, current_step='Completed',
            )
            ScanJob.objects.filter(pk=job1.pk).update(created_at=t1)

            table_4_4_vulns = [
                ('Exposed Remote Management Port (3389)', 'منفذ إدارة عن بُعد مفتوح (RDP 3389)', 'critical', 'nmap', 3389, 'ms-wbt-server', True, False, False),
                ('Outdated Web Server Version (Apache 2.4.49)', 'إصدار قديم من خادم الويب', 'high', 'nmap', 80, 'http', False, True, False),
                ('Service Vulnerable to Denial of Service (Slowloris)', 'خدمة معرّضة لتعطيل الخدمة', 'high', 'nikto', 80, 'http', False, False, True),
                ('Missing X-Frame-Options Security Header', 'غياب ترويسة الأمان X-Frame-Options', 'medium', 'nikto', 443, 'https', True, False, False),
                ('Missing Content-Security-Policy Header', 'غياب ترويسة الأمان CSP', 'medium', 'nikto', 443, 'https', True, False, False),
                ('SSH Banner Version Disclosure', 'كشف إصدار خدمة SSH', 'low', 'nmap', 22, 'ssh', False, False, True),
                ('HTTP Server Banner Version Disclosure', 'كشف إصدار خادم الويب في الترويسة', 'low', 'nikto', 80, 'http', False, False, True),
                ('SMTP Service Banner Disclosure', 'كشف إصدار خدمة البريد', 'low', 'nmap', 25, 'smtp', False, False, True),
            ]
            v_objs_1 = []
            for en_t, ar_t, sev, src, port, srv, c, i, a in table_4_4_vulns:
                v = Vulnerability.objects.create(
                    scan_job=job1, organization=org1,
                    title=en_t, title_ar=ar_t,
                    description=f'{en_t} detected on port {port}.',
                    description_ar=f'تم رصد {ar_t} على المنفذ {port}.',
                    severity=sev, source=src, affected_port=port,
                    affected_protocol='tcp', affected_service=srv,
                    affects_confidentiality=c, affects_integrity=i, affects_availability=a,
                )
                v_objs_1.append(v)

            ai.enrich_vulnerabilities(v_objs_1)
            sc1 = SecurityScore.calculate(v_objs_1)
            sum1_ar, _ = ai.get_executive_summary(job1, sc1['score'], v_objs_1, 'ar')
            sum1_en, _ = ai.get_executive_summary(job1, sc1['score'], v_objs_1, 'en')
            s_obj1 = SecurityScore.objects.create(
                scan_job=job1, organization=org1, asset=asset1,
                score=sc1['score'], category=sc1['category'],
                critical_count=1, high_count=2, medium_count=2, low_count=3,
                total_vulnerabilities=8, score_breakdown=sc1['breakdown'],
                executive_summary_ar=sum1_ar, executive_summary_en=sum1_en,
            )
            SecurityScore.objects.filter(pk=s_obj1.pk).update(calculated_at=t1 + timedelta(minutes=12))

            # Follow-up Scan 2 after remediating Critical & High -> Score improves from 55.0 to 89.8!
            t2 = timezone.now() - timedelta(days=2)
            job2 = ScanJob.objects.create(
                organization=org1, asset=asset1, initiated_by=user1,
                scan_type=ScanJob.ScanType.STANDARD,
                status=ScanJob.Status.COMPLETED,
                use_nmap=True, use_nikto=True,
                nmap_flags='-sV -sC --top-ports 1000 -T3 --open',
                nikto_flags='-Tuning 123 -timeout 30',
                started_at=t2, completed_at=t2 + timedelta(minutes=6),
                progress_percent=100, current_step='Completed',
            )
            ScanJob.objects.filter(pk=job2.pk).update(created_at=t2)

            v_objs_2 = []
            for en_t, ar_t, sev, src, port, srv, c, i, a in table_4_4_vulns[3:]:
                v = Vulnerability.objects.create(
                    scan_job=job2, organization=org1,
                    title=en_t, title_ar=ar_t,
                    description=f'{en_t} detected on port {port}.',
                    description_ar=f'تم رصد {ar_t} على المنفذ {port}.',
                    severity=sev, source=src, affected_port=port,
                    affected_protocol='tcp', affected_service=srv,
                    affects_confidentiality=c, affects_integrity=i, affects_availability=a,
                )
                v_objs_2.append(v)

            ai.enrich_vulnerabilities(v_objs_2)
            sc2 = SecurityScore.calculate(v_objs_2, previous_score=sc1['score'])
            sum2_ar, _ = ai.get_executive_summary(job2, sc2['score'], v_objs_2, 'ar')
            sum2_en, _ = ai.get_executive_summary(job2, sc2['score'], v_objs_2, 'en')
            s_obj2 = SecurityScore.objects.create(
                scan_job=job2, organization=org1, asset=asset1,
                score=sc2['score'], category=sc2['category'],
                critical_count=0, high_count=0, medium_count=2, low_count=3,
                total_vulnerabilities=5, score_breakdown=sc2['breakdown'],
                executive_summary_ar=sum2_ar, executive_summary_en=sum2_en,
                previous_score=sc1['score'], score_change=sc2['score_change'],
            )
            SecurityScore.objects.filter(pk=s_obj2.pk).update(calculated_at=t2 + timedelta(minutes=6))

            asset1.latest_score = sc2['score']
            asset1.latest_scan_at = t2 + timedelta(minutes=6)
            asset1.save(update_fields=['latest_score', 'latest_scan_at'])

            # Generate PDF & JSON reports for Table 4-4 scan
            for job_ref, lang in [(job1, 'ar'), (job2, 'ar')]:
                gen = ShieldHubReportGenerator(job_ref, language=lang)
                rel = Path('reports') / str(org1.id) / f'shieldhub_showcase_{str(job_ref.id)[:8]}_{lang}.pdf'
                pdf_b = gen.generate(str(Path(settings.MEDIA_ROOT) / rel))
                Report.objects.create(
                    scan_job=job_ref, organization=org1, generated_by=user1,
                    format='pdf', language=lang, file_path=str(rel), file_size=len(pdf_b)
                )

            log_action(user=user1, action=AuditLog.Action.SCAN_START, description="Completed Table 4-4 benchmark & remediation verification scans", organization=org1)
            self.stdout.write(self.style.SUCCESS(f"Seeded Org 1 Table 4-4 showcase (Score {sc1['score']} -> {sc2['score']})"))

        # ── Org 2: Distinct Tenant Data for Multi-Tenancy Demonstration ───────
        asset2, _ = Asset.objects.get_or_create(
            organization=org2,
            target='shop.horizon-retail.example',
            defaults={
                'name': 'متجر الأفق الإلكتروني',
                'asset_type': Asset.AssetType.DOMAIN,
                'description': 'المتجر الإلكتروني الرئيسي لمؤسسة الأفق التجارية.',
                'verification_status': Asset.VerificationStatus.VERIFIED,
                'verification_method': Asset.VerificationMethod.DNS_TXT,
                'verified_at': timezone.now() - timedelta(days=3),
                'added_by': user2,
            }
        )
        if not ScanJob.objects.filter(asset=asset2).exists():
            t3 = timezone.now() - timedelta(days=1)
            job3 = ScanJob.objects.create(
                organization=org2, asset=asset2, initiated_by=user2,
                scan_type=ScanJob.ScanType.STANDARD,
                status=ScanJob.Status.COMPLETED,
                use_nmap=True, use_nikto=True,
                started_at=t3, completed_at=t3 + timedelta(minutes=5),
                progress_percent=100, current_step='Completed',
            )
            v2_1 = Vulnerability.objects.create(
                scan_job=job3, organization=org2,
                title='Unencrypted FTP Service Exposed on Port 21',
                title_ar='خدمة FTP غير مشفرة مكشوفة على المنفذ 21',
                description='FTP transmits credentials in plaintext.',
                description_ar='خدمة نقل الملفات FTP تعمل بدون تشفير.',
                severity='medium', source='nmap', affected_port=21,
                affected_protocol='tcp', affected_service='ftp',
                affects_confidentiality=True,
            )
            v2_2 = Vulnerability.objects.create(
                scan_job=job3, organization=org2,
                title='Directory Listing Enabled on /uploads/',
                title_ar='تفعيل استعراض محتويات المجلد /uploads/',
                description='Directory indexing is enabled.',
                description_ar='خاصية عرض الملفات مفعلة على مسار الرفع.',
                severity='medium', source='nikto', affected_port=443,
                affected_protocol='tcp', affected_service='https',
                affects_confidentiality=True,
            )
            ai.enrich_vulnerabilities([v2_1, v2_2])
            sc3 = SecurityScore.calculate([v2_1, v2_2])
            sum3_ar, _ = ai.get_executive_summary(job3, sc3['score'], [v2_1, v2_2], 'ar')
            sum3_en, _ = ai.get_executive_summary(job3, sc3['score'], [v2_1, v2_2], 'en')
            SecurityScore.objects.create(
                scan_job=job3, organization=org2, asset=asset2,
                score=sc3['score'], category=sc3['category'],
                medium_count=2, total_vulnerabilities=2,
                score_breakdown=sc3['breakdown'],
                executive_summary_ar=sum3_ar, executive_summary_en=sum3_en,
            )
            asset2.latest_score = sc3['score']
            asset2.latest_scan_at = timezone.now()
            asset2.save(update_fields=['latest_score', 'latest_scan_at'])
            log_action(user=user2, action=AuditLog.Action.SCAN_START, description="Completed security scan on shop.horizon-retail.example", organization=org2)
            self.stdout.write(self.style.SUCCESS(f"Seeded Org 2 tenant data (Score {sc3['score']})"))
