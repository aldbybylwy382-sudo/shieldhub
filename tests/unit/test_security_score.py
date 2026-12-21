"""
Unit Tests — Security Score Algorithm
Formula: Security Score = max(0, 100 - sum(W * M))
Validates against Table 4-4 from the ShieldHub academic project document.
"""
from unittest.mock import MagicMock
from django.test import TestCase
from django.conf import settings
from apps.results.models import SecurityScore


class SecurityScoreAlgorithmTest(TestCase):

    def _make_vuln(self, severity, conf=False, integ=False, avail=False):
        weights = settings.SECURITY_SCORE_WEIGHTS
        cia = settings.CIA_MULTIPLIERS

        vuln = MagicMock()
        vuln.id = '00000000-0000-0000-0000-000000000001'
        vuln.title = f'Mock {severity}'
        vuln.severity = severity
        vuln.affects_confidentiality = conf
        vuln.affects_integrity = integ
        vuln.affects_availability = avail
        vuln.score_weight = weights.get(severity, 0)

        multipliers = []
        if conf:
            multipliers.append(cia['confidentiality'])
        if integ:
            multipliers.append(cia['integrity'])
        if avail:
            multipliers.append(cia['availability'])
        vuln.cia_multiplier = max(multipliers) if multipliers else cia['availability']
        return vuln

    def test_academic_document_table_4_4_exact(self):
        """
        Verify exact calculation from project document Table 4-4:
        1. منفذ إدارة عن بُعد مفتوح: Critical (W=15), Confidentiality (M=1.2) -> 18.0
        2. إصدار قديم من خادم الويب: High (W=8), Integrity (M=1.1) -> 8.8
        3. خدمة معرّضة لتعطيل الخدمة: High (W=8), Availability (M=1.0) -> 8.0
        4. غياب ترويسات الأمان (ثغرتان): 2 x Medium (W=3), Confidentiality (M=1.2) -> 7.2
        5. كشف إصدار الخدمة (3 ثغرات): 3 x Low (W=1), Availability (M=1.0) -> 3.0
        Total deduction = 45.0
        Final Score = 100 - 45.0 = 55.0 -> Category: warning (تحذير)
        """
        vulns = [
            self._make_vuln('critical', conf=True),
            self._make_vuln('high', integ=True),
            self._make_vuln('high', avail=True),
            self._make_vuln('medium', conf=True),
            self._make_vuln('medium', conf=True),
            self._make_vuln('low', avail=True),
            self._make_vuln('low', avail=True),
            self._make_vuln('low', avail=True),
        ]

        result = SecurityScore.calculate(vulns)
        self.assertEqual(result['total_deduction'], 45.0)
        self.assertEqual(result['score'], 55.0)
        self.assertEqual(result['category'], 'warning')

    def test_perfect_score_no_vulns(self):
        result = SecurityScore.calculate([])
        self.assertEqual(result['score'], 100.0)
        self.assertEqual(result['category'], 'excellent')

    def test_score_floored_at_zero(self):
        vulns = [self._make_vuln('critical', conf=True) for _ in range(10)]
        result = SecurityScore.calculate(vulns)
        self.assertEqual(result['score'], 0.0)
        self.assertEqual(result['category'], 'critical')

    def test_category_boundaries(self):
        # Excellent >= 85
        self.assertEqual(SecurityScore.calculate([self._make_vuln('low', conf=True)])['category'], 'excellent')
        # Good 70 - <85 (100 - 19.2 = 80.8)
        self.assertEqual(SecurityScore.calculate([self._make_vuln('high', conf=True) for _ in range(2)])['category'], 'good')
        # Warning 50 - <70 (100 - 38.4 = 61.6)
        self.assertEqual(SecurityScore.calculate([self._make_vuln('high', conf=True) for _ in range(4)])['category'], 'warning')
        # Critical < 50 (100 - 72.0 = 28.0)
        self.assertEqual(SecurityScore.calculate([self._make_vuln('critical', conf=True) for _ in range(4)])['category'], 'critical')

    def test_cia_multiplier_uses_highest(self):
        vuln = self._make_vuln('high', conf=True, integ=True, avail=True)
        result = SecurityScore.calculate([vuln])
        self.assertEqual(result['breakdown'][0]['cia_multiplier'], 1.2)

    def test_score_change_tracking(self):
        vulns = [self._make_vuln('high', conf=True)]  # 100 - 9.6 = 90.4
        result = SecurityScore.calculate(vulns, previous_score=80.0)
        self.assertAlmostEqual(result['score_change'], 10.4, places=1)

    def test_info_vulns_not_counted(self):
        vuln = self._make_vuln('info', conf=True)
        result = SecurityScore.calculate([vuln])
        self.assertEqual(result['score'], 100.0)
