"""
Unit Tests — AI Engine (Gemini + 10s Timeout Fallback + Sanitization) & ResultProcessor
"""
from unittest.mock import patch, MagicMock
from django.test import TestCase, override_settings
from apps.ai_engine.engine import AIEngine, FallbackEngine, sanitize_for_ai
from apps.organizations.models import Organization
from apps.assets.models import Asset
from apps.scanner.models import ScanJob
from apps.scanner.engine import NmapScanner, NiktoScanner
from apps.results.models import Vulnerability
from apps.results.processor import ResultProcessor


SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="93.184.216.34" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="23">
        <state state="open" reason="syn-ack"/>
        <service name="telnet" product="Linux telnetd"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.18.0"/>
        <script id="http-vuln-cve2021-41773" output="VULNERABLE: Path Traversal CVE-2021-41773"/>
      </port>
    </ports>
  </host>
  <runstats><finished elapsed="3.21" summary="Nmap done"/></runstats>
</nmaprun>
"""

SAMPLE_NIKTO_JSON = """{
  "host": "93.184.216.34",
  "port": "80",
  "vulnerabilities": [
    {
      "id": "999997",
      "OSVDB": "3268",
      "method": "GET",
      "url": "/images/",
      "msg": "Directory listing enabled on /images/"
    },
    {
      "id": "999998",
      "OSVDB": "0",
      "method": "GET",
      "url": "/",
      "msg": "The anti-clickjacking X-Frame-Options header is not present. CVE-2021-41773"
    }
  ]
}"""


class SanitizationAndAITest(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name='AI Test Org')
        self.asset = Asset.objects.create(
            organization=self.org, name='Test Domain', target='example.com',
            verification_status=Asset.VerificationStatus.VERIFIED,
        )
        self.scan = ScanJob.objects.create(
            organization=self.org, asset=self.asset, scan_type='standard'
        )
        self.vuln = Vulnerability.objects.create(
            scan_job=self.scan,
            organization=self.org,
            title='Exposed Telnet Service',
            description='Telnet running on port 23',
            severity='critical',
            source='nmap',
            affected_port=23,
            affected_service='telnet',
            affects_confidentiality=True,
        )

    def test_sensitive_data_sanitized_before_ai(self):
        raw = "password=SuperSecret123 api_key=AIzaSyDummyKey1234567890123456789012345 host=192.168.1.50 user=admin@secret.com"
        cleaned = sanitize_for_ai(raw)
        self.assertNotIn('SuperSecret123', cleaned)
        self.assertNotIn('192.168.1.50', cleaned)
        self.assertNotIn('admin@secret.com', cleaned)
        self.assertNotIn('AIzaSyDummyKey', cleaned)
        self.assertIn('[REDACTED]', cleaned)
        self.assertIn('[INTERNAL_IP]', cleaned)
        self.assertIn('[EMAIL_REDACTED]', cleaned)

    @override_settings(GEMINI_API_KEY='')
    def test_offline_fallback_works_without_api_key(self):
        ai = AIEngine()
        used = ai.enrich_vulnerabilities([self.vuln])
        self.vuln.refresh_from_db()
        self.assertEqual(used, 'fallback')
        self.assertEqual(self.vuln.ai_source, 'fallback')
        self.assertIn('Telnet', self.vuln.ai_recommendation_ar)
        self.assertIn('SSH', self.vuln.ai_recommendation)

    @override_settings(GEMINI_API_KEY='fake-test-key', GEMINI_TIMEOUT=1)
    def test_gemini_timeout_triggers_fallback(self):
        ai = AIEngine()
        with patch.object(ai.gemini, '_call_with_timeout', side_effect=TimeoutError("Timed out after 10s")):
            used = ai.enrich_vulnerabilities([self.vuln])
            self.vuln.refresh_from_db()
            self.assertEqual(used, 'fallback')
            self.assertEqual(self.vuln.ai_source, 'fallback')
            self.assertTrue(len(self.vuln.ai_recommendation_ar) > 10)

    @override_settings(GEMINI_API_KEY='fake-test-key')
    def test_gemini_success_bilingual(self):
        ai = AIEngine()
        mock_json = '{"explanation_ar":"خطر حرج","explanation_en":"Critical risk","recommendation_ar":"1. عطل Telnet","recommendation_en":"1. Disable Telnet","priority":1}'
        with patch.object(ai.gemini, '_call_with_timeout', return_value=mock_json):
            used = ai.enrich_vulnerabilities([self.vuln])
            self.vuln.refresh_from_db()
            self.assertEqual(used, 'gemini')
            self.assertEqual(self.vuln.ai_source, 'gemini')
            self.assertEqual(self.vuln.ai_recommendation_ar, '1. عطل Telnet')
            self.assertEqual(self.vuln.ai_priority, 1)


class ScannerParserAndProcessorTest(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name='Parser Org')
        self.asset = Asset.objects.create(
            organization=self.org, name='Web Server', target='example.com',
            verification_status=Asset.VerificationStatus.VERIFIED,
        )
        self.scan = ScanJob.objects.create(
            organization=self.org, asset=self.asset, scan_type='standard',
            use_nmap=True, use_nikto=True
        )

    def test_nmap_and_nikto_parsing_and_deduplication(self):
        nmap_parsed = NmapScanner()._parse_xml(SAMPLE_NMAP_XML)
        nikto_parsed = NiktoScanner()._parse_output(SAMPLE_NIKTO_JSON, port=80)

        self.assertEqual(len(nmap_parsed['open_ports']), 2)
        self.assertTrue(len(nmap_parsed['vulnerabilities']) >= 2)
        self.assertEqual(len(nikto_parsed['vulnerabilities']), 2)

        processor = ResultProcessor(self.scan)
        saved = processor.process(nmap_parsed, nikto_parsed)

        # CVE-2021-41773 on port 80 appeared in both Nmap and Nikto -> should be deduplicated into 1!
        cve_vulns = [v for v in saved if v.cve_id == 'CVE-2021-41773']
        self.assertEqual(len(cve_vulns), 1)
        # Source preserved
        self.assertIn(cve_vulns[0].source, ['nmap', 'nikto'])
