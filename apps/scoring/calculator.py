"""
ShieldHub — Security Score Calculator
Formula: Security Score = max(0, 100 - sum(W * M))
Weights (W): Critical=15, High=8, Medium=3, Low=1
CIA Multipliers (M): Confidentiality=1.2, Integrity=1.1, Availability=1.0
Uses highest multiplier among affected CIA principles.
Categories: >=85 Excellent, 70-<85 Good, 50-<70 Warning, <50 Critical Risk
"""
from django.conf import settings


def get_weights():
    return getattr(settings, 'SECURITY_SCORE_WEIGHTS', {
        'critical': 15,
        'high': 8,
        'medium': 3,
        'low': 1,
    })


def get_cia_multipliers():
    return getattr(settings, 'CIA_MULTIPLIERS', {
        'confidentiality': 1.2,
        'integrity': 1.1,
        'availability': 1.0,
    })


def get_cia_multiplier_for_vuln(vuln) -> float:
    m = get_cia_multipliers()
    multipliers = []
    if getattr(vuln, 'affects_confidentiality', False):
        multipliers.append(m['confidentiality'])
    if getattr(vuln, 'affects_integrity', False):
        multipliers.append(m['integrity'])
    if getattr(vuln, 'affects_availability', False):
        multipliers.append(m['availability'])
    return max(multipliers) if multipliers else m['availability']


def classify_score(score: float) -> str:
    if score >= 85:
        return 'excellent'
    if score >= 70:
        return 'good'
    if score >= 50:
        return 'warning'
    return 'critical'


def calculate_security_score(vulnerabilities, previous_score=None) -> dict:
    """
    Calculate Security Score = max(0, 100 - sum(W * M)).
    Returns dict with score, category, breakdown, total_deduction, score_change.
    """
    weights = get_weights()
    total_deduction = 0.0
    breakdown = []

    for vuln in vulnerabilities:
        severity = getattr(vuln, 'severity', 'info')
        if severity == 'info':
            continue
        w = weights.get(severity, 0)
        m = get_cia_multiplier_for_vuln(vuln)
        deduction = round(w * m, 2)
        total_deduction += deduction
        breakdown.append({
            'vuln_id': str(getattr(vuln, 'id', '')),
            'title': getattr(vuln, 'title', ''),
            'severity': severity,
            'weight': w,
            'cia_multiplier': m,
            'deduction': deduction,
        })

    score = max(0.0, round(100.0 - total_deduction, 2))
    category = classify_score(score)

    score_change = None
    if previous_score is not None:
        score_change = round(score - previous_score, 2)

    return {
        'score': score,
        'category': category,
        'total_deduction': round(total_deduction, 2),
        'breakdown': breakdown,
        'score_change': score_change,
    }
