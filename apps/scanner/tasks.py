"""
ShieldHub — Celery Tasks for Scanner
Pipeline: Raw Scan Results -> Normalization -> Deduplication -> Classification -> Security Score -> AI Recommendations -> Final Report Ready
"""
import logging
from celery import shared_task
from django.utils import timezone

logger = logging.getLogger(__name__)


@shared_task(
    bind=True,
    max_retries=0,
    name='scanner.run_scan',
    track_started=True,
)
def run_scan_task(self, scan_job_id: str):
    """
    Main Celery task executing Nmap and/or Nikto against an authorized verified asset.
    """
    from apps.scanner.models import ScanJob, RawScanResult
    from apps.scanner.engine import NmapScanner, NiktoScanner, ScanError, SecurityError
    from apps.results.models import SecurityScore
    from apps.ai_engine.engine import AIEngine
    from apps.results.processor import ResultProcessor

    try:
        scan_job = ScanJob.objects.select_related('asset', 'organization').get(id=scan_job_id)
    except ScanJob.DoesNotExist:
        logger.error(f"ScanJob {scan_job_id} not found")
        return

    # Enforce asset verification before executing any scan
    if not scan_job.asset.is_verified:
        scan_job.mark_failed("Asset ownership is not verified. Scanning is prohibited without authorization.")
        return

    # Check if already cancelled before start
    if scan_job.status == ScanJob.Status.CANCELLED:
        return

    scan_job.celery_task_id = self.request.id or ''
    scan_job.mark_running()
    logger.info(f"Starting scan job {scan_job_id} on {scan_job.asset.target}")

    nmap_results = None
    nikto_results = None

    try:
        target = scan_job.asset.target
        scan_type = scan_job.scan_type
        is_guest_demo = getattr(scan_job.organization, 'contact_email', '').endswith('@demo.shieldhub.local')

        # ── Safe Demo Sandbox Simulation (never executes real external scans) ─
        if is_guest_demo:
            scan_job.current_step = '[DEMO] Running safe simulated Nmap & Nikto assessment...'
            scan_job.progress_percent = 40
            scan_job.save(update_fields=['current_step', 'progress_percent'])

            nmap_results = {
                'host': target,
                'open_ports': [
                    {'port': 80, 'protocol': 'tcp', 'state': 'open', 'service': {'name': 'http', 'product': 'nginx', 'version': '1.22 (DEMO)'}},
                    {'port': 443, 'protocol': 'tcp', 'state': 'open', 'service': {'name': 'https', 'product': 'nginx', 'version': '1.22 (DEMO)'}},
                    {'port': 22, 'protocol': 'tcp', 'state': 'open', 'service': {'name': 'ssh', 'product': 'OpenSSH', 'version': '8.9 (DEMO)'}},
                ],
                'findings': [
                    {'title': 'SSH Version Banner Disclosure [DEMO]', 'severity': 'low', 'port': 22, 'description': '[نتيجة محاكاة تجريبية Demo] كشف إصدار خدمة SSH على المنفذ 22.'},
                ],
            }
            RawScanResult.objects.create(
                scan_job=scan_job, tool=RawScanResult.Tool.NMAP,
                raw_output=f"[DEMO SIMULATION] Simulated Nmap scan for {target}",
                parsed_data=nmap_results,
            )
            if scan_job.use_nikto:
                nikto_results = {
                    'host': target,
                    'findings': [
                        {'title': 'Missing Content-Security-Policy Header [DEMO]', 'severity': 'medium', 'port': 443, 'description': '[نتيجة محاكاة تجريبية Demo] غياب ترويسة الأمان CSP.'},
                        {'title': 'Missing X-Frame-Options Header [DEMO]', 'severity': 'medium', 'port': 443, 'description': '[نتيجة محاكاة تجريبية Demo] غياب ترويسة X-Frame-Options.'},
                    ],
                }
                RawScanResult.objects.create(
                    scan_job=scan_job, tool=RawScanResult.Tool.NIKTO,
                    raw_output=f"[DEMO SIMULATION] Simulated Nikto scan for {target}",
                    parsed_data=nikto_results,
                )
        else:
            # ── Step 1: Nmap ──────────────────────────────────────────────────
            if scan_job.use_nmap:
                scan_job.current_step = 'Running Nmap port & service discovery...'
                scan_job.progress_percent = 15
                scan_job.save(update_fields=['current_step', 'progress_percent'])

                nmap = NmapScanner()
                nmap_data = nmap.scan(target, scan_type)

                RawScanResult.objects.create(
                    scan_job=scan_job,
                    tool=RawScanResult.Tool.NMAP,
                    raw_output=nmap_data['raw'],
                    parsed_data=nmap_data['parsed'],
                )
                nmap_results = nmap_data['parsed']

                scan_job.progress_percent = 45
                scan_job.current_step = 'Nmap completed'
                scan_job.save(update_fields=['progress_percent', 'current_step'])

            # ── Step 2: Nikto ─────────────────────────────────────────────────
            if scan_job.use_nikto:
                scan_job.current_step = 'Running Nikto web vulnerability scan...'
                scan_job.progress_percent = 55
                scan_job.save(update_fields=['current_step', 'progress_percent'])

                port = 443 if target.lower().startswith('https://') else 80
                use_ssl = target.lower().startswith('https://')
                if nmap_results:
                    for port_data in nmap_results.get('open_ports', []):
                        if port_data['port'] in [443, 8443]:
                            port = port_data['port']
                            use_ssl = True
                            break
                        elif port_data['port'] in [80, 8080]:
                            port = port_data['port']
                            use_ssl = False
                            break

                nikto = NiktoScanner()
                nikto_data = nikto.scan(target, scan_type, port=port, ssl=use_ssl)

                RawScanResult.objects.create(
                    scan_job=scan_job,
                    tool=RawScanResult.Tool.NIKTO,
                    raw_output=nikto_data['raw'],
                    parsed_data=nikto_data['parsed'],
                )
                nikto_results = nikto_data['parsed']

                scan_job.progress_percent = 75
                scan_job.current_step = 'Nikto completed'
                scan_job.save(update_fields=['progress_percent', 'current_step'])

        # ── Step 3: Normalization, Deduplication & Classification ───────────────
        scan_job.current_step = 'Normalizing & deduplicating results...'
        scan_job.progress_percent = 82
        scan_job.save(update_fields=['current_step', 'progress_percent'])

        processor = ResultProcessor(scan_job)
        vulnerabilities = processor.process(nmap_results, nikto_results)

        # ── Step 4: Security Score ────────────────────────────────────────────
        scan_job.current_step = 'Calculating Security Score...'
        scan_job.progress_percent = 88
        scan_job.save(update_fields=['current_step', 'progress_percent'])

        previous_score = None
        prev_score_obj = SecurityScore.objects.filter(
            asset=scan_job.asset
        ).exclude(scan_job=scan_job).order_by('-calculated_at').first()
        if prev_score_obj:
            previous_score = prev_score_obj.score

        score_data = SecurityScore.calculate(vulnerabilities, previous_score)

        # ── Step 5: AI Recommendations & Executive Summary ────────────────────
        scan_job.current_step = 'Generating AI recommendations...'
        scan_job.progress_percent = 94
        scan_job.save(update_fields=['current_step', 'progress_percent'])

        ai = AIEngine()
        ai_used = 'fallback'
        summary_ar = ''
        summary_en = ''
        try:
            ai_used = ai.enrich_vulnerabilities(vulnerabilities)
            summary_ar, sum_engine_ar = ai.get_executive_summary(
                scan_job, score_data['score'], vulnerabilities, 'ar'
            )
            summary_en, sum_engine_en = ai.get_executive_summary(
                scan_job, score_data['score'], vulnerabilities, 'en'
            )
            if sum_engine_ar == 'gemini' or sum_engine_en == 'gemini':
                ai_used = 'gemini'
        except Exception as ai_err:
            logger.warning(f"AI enrichment fallback: {ai_err}")
            summary_ar = ai.fallback.get_executive_summary(scan_job, score_data['score'], vulnerabilities, 'ar')
            summary_en = ai.fallback.get_executive_summary(scan_job, score_data['score'], vulnerabilities, 'en')

        SecurityScore.objects.create(
            scan_job=scan_job,
            organization=scan_job.organization,
            asset=scan_job.asset,
            score=score_data['score'],
            category=score_data['category'],
            critical_count=sum(1 for v in vulnerabilities if v.severity == 'critical'),
            high_count=sum(1 for v in vulnerabilities if v.severity == 'high'),
            medium_count=sum(1 for v in vulnerabilities if v.severity == 'medium'),
            low_count=sum(1 for v in vulnerabilities if v.severity == 'low'),
            info_count=sum(1 for v in vulnerabilities if v.severity == 'info'),
            total_vulnerabilities=len(vulnerabilities),
            score_breakdown=score_data['breakdown'],
            executive_summary_ar=summary_ar,
            executive_summary_en=summary_en,
            ai_engine_used=ai_used,
            previous_score=previous_score,
            score_change=score_data.get('score_change'),
        )

        # Update asset's latest score
        scan_job.asset.latest_score = score_data['score']
        scan_job.asset.latest_scan_at = timezone.now()
        scan_job.asset.save(update_fields=['latest_score', 'latest_scan_at'])

        scan_job.current_step = 'Completed'
        scan_job.mark_completed()
        logger.info(f"Scan job {scan_job_id} completed. Score: {score_data['score']}")

    except SecurityError as e:
        scan_job.mark_failed(f"Security policy violation: {e}")
        logger.error(f"Security error in scan {scan_job_id}: {e}")

    except ScanError as e:
        scan_job.mark_failed(str(e))
        logger.error(f"Scan error in {scan_job_id}: {e}")

    except Exception as e:
        scan_job.mark_failed(str(e))
        logger.exception(f"Unexpected error in scan {scan_job_id}: {e}")
