"""
ShieldHub — Result Processor
Pipeline: Raw Scan Results -> Normalization -> Deduplication -> Classification -> Save
"""
import hashlib
import logging
from typing import Optional
from apps.results.models import Vulnerability

logger = logging.getLogger(__name__)


class ResultProcessor:
    def __init__(self, scan_job):
        self.scan_job = scan_job
        self.org = scan_job.organization

    def process(self, nmap_results: Optional[dict], nikto_results: Optional[dict]) -> list:
        """
        Full processing pipeline:
        Raw -> Normalization -> Deduplication -> Classification -> Save
        Preserves source attribution without losing RawScanResult.
        """
        raw_vulns = []

        if nmap_results:
            raw_vulns.extend(self._normalize_nmap(nmap_results))

        if nikto_results:
            raw_vulns.extend(self._normalize_nikto(nikto_results))

        unique_vulns = self._deduplicate(raw_vulns)

        saved = []
        for vuln_data in unique_vulns:
            classified = self._classify(vuln_data)
            vuln = self._save_vulnerability(classified)
            if vuln:
                saved.append(vuln)

        logger.info(f"Processed {len(raw_vulns)} raw -> {len(saved)} unique vulnerabilities")
        return saved

    def _normalize_nmap(self, nmap_data: dict) -> list:
        vulns = []
        for vuln in nmap_data.get('vulnerabilities', []):
            vulns.append({
                'title': vuln.get('title', 'Unknown Issue'),
                'title_ar': vuln.get('title_ar', ''),
                'description': vuln.get('description', ''),
                'description_ar': vuln.get('description_ar', ''),
                'severity': (vuln.get('severity', 'low') or 'low').lower(),
                'source': 'nmap',
                'cve_id': (vuln.get('cve', '') or '').upper(),
                'reference_url': vuln.get('reference', ''),
                'affected_port': vuln.get('port'),
                'affected_protocol': vuln.get('protocol', 'tcp'),
                'affected_service': vuln.get('service', ''),
                'affected_path': '',
                'affects_confidentiality': bool(vuln.get('affects_confidentiality', False)),
                'affects_integrity': bool(vuln.get('affects_integrity', False)),
                'affects_availability': bool(vuln.get('affects_availability', False)),
            })
        return vulns

    def _normalize_nikto(self, nikto_data: dict) -> list:
        vulns = []
        for vuln in nikto_data.get('vulnerabilities', []):
            vulns.append({
                'title': vuln.get('title', 'Nikto Finding'),
                'title_ar': vuln.get('title_ar', ''),
                'description': vuln.get('description', ''),
                'description_ar': vuln.get('description_ar', ''),
                'severity': (vuln.get('severity', 'low') or 'low').lower(),
                'source': 'nikto',
                'cve_id': (vuln.get('cve', '') or '').upper(),
                'reference_url': vuln.get('reference', ''),
                'affected_port': vuln.get('port'),
                'affected_protocol': 'tcp',
                'affected_service': vuln.get('service', 'http'),
                'affected_path': vuln.get('path', '/'),
                'affects_confidentiality': bool(vuln.get('affects_confidentiality', False)),
                'affects_integrity': bool(vuln.get('affects_integrity', False)),
                'affects_availability': bool(vuln.get('affects_availability', False)),
            })
        return vulns

    def _fingerprint(self, vuln_data: dict) -> str:
        """
        Generate deterministic fingerprint for deduplication.
        If CVE is present, deduplicate by CVE + port across tools;
        otherwise normalize title, port, service, and path.
        """
        cve = (vuln_data.get('cve_id') or '').strip().upper()
        port = str(vuln_data.get('affected_port') or '')
        if cve:
            key = f"CVE|{cve}|{port}"
        else:
            norm_title = ' '.join((vuln_data.get('title') or '').lower().split())
            service = (vuln_data.get('affected_service') or '').lower().strip()
            path = (vuln_data.get('affected_path') or '').lower().strip()
            key = f"{norm_title}|{port}|{service}|{path}"
        return hashlib.sha256(key.encode('utf-8')).hexdigest()

    def _deduplicate(self, vulns: list) -> list:
        """Remove duplicate findings while retaining highest severity and merged CIA impact."""
        severity_rank = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'info': 0}
        seen = {}
        for vuln in vulns:
            fp = self._fingerprint(vuln)
            vuln['fingerprint'] = fp
            if fp not in seen:
                seen[fp] = vuln
            else:
                existing = seen[fp]
                # Keep higher severity if duplicate found
                if severity_rank.get(vuln['severity'], 0) > severity_rank.get(existing['severity'], 0):
                    existing['severity'] = vuln['severity']
                # Merge CIA impacts
                existing['affects_confidentiality'] |= vuln['affects_confidentiality']
                existing['affects_integrity'] |= vuln['affects_integrity']
                existing['affects_availability'] |= vuln['affects_availability']
        return list(seen.values())

    def _classify(self, vuln_data: dict) -> dict:
        """Ensure severity and CIA defaults are valid."""
        valid_severities = {'critical', 'high', 'medium', 'low', 'info'}
        if vuln_data.get('severity') not in valid_severities:
            vuln_data['severity'] = 'low'

        if not (
            vuln_data.get('affects_confidentiality')
            or vuln_data.get('affects_integrity')
            or vuln_data.get('affects_availability')
        ):
            vuln_data['affects_availability'] = True
        return vuln_data

    def _save_vulnerability(self, vuln_data: dict) -> Optional[Vulnerability]:
        try:
            fp = vuln_data.get('fingerprint', '')
            if fp and Vulnerability.objects.filter(
                scan_job=self.scan_job, fingerprint=fp
            ).exists():
                return None

            ref_url = vuln_data.get('reference_url', '') or ''
            if ref_url and not ref_url.startswith(('http://', 'https://')):
                ref_url = ''

            return Vulnerability.objects.create(
                scan_job=self.scan_job,
                organization=self.org,
                title=vuln_data.get('title', '')[:500],
                title_ar=vuln_data.get('title_ar', '')[:500],
                description=vuln_data.get('description', ''),
                description_ar=vuln_data.get('description_ar', ''),
                severity=vuln_data.get('severity', 'low'),
                source=vuln_data.get('source', 'nmap'),
                cve_id=vuln_data.get('cve_id', '')[:50],
                reference_url=ref_url[:200],
                affected_port=vuln_data.get('affected_port'),
                affected_protocol=(vuln_data.get('affected_protocol') or 'tcp')[:10],
                affected_service=(vuln_data.get('affected_service') or '')[:100],
                affected_path=(vuln_data.get('affected_path') or '')[:500],
                affects_confidentiality=vuln_data.get('affects_confidentiality', False),
                affects_integrity=vuln_data.get('affects_integrity', False),
                affects_availability=vuln_data.get('affects_availability', False),
                fingerprint=fp[:64],
            )
        except Exception as e:
            logger.error(f"Error saving vulnerability: {e}")
            return None
