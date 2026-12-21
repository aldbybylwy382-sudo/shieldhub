"""
ShieldHub — AI Engine
Google Gemini API (10s timeout) + Local Rule-Based Fallback Engine
Never sends passwords, API keys, tokens, or sensitive PII/internal IPs.
"""
import logging
import re
import json
import threading
from django.conf import settings

logger = logging.getLogger(__name__)


# ── Sensitive Data Sanitization ───────────────────────────────────────────────

SENSITIVE_PATTERNS = [
    (re.compile(r'(?i)(password|passwd|pwd|secret|api[_-]?key|token|bearer|authorization)\s*[:=]\s*\S+'), r'\1=[REDACTED]'),
    (re.compile(r'\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168|127\.\d{1,3}|169\.254)\.\d{1,3}\.\d{1,3}\b'), '[INTERNAL_IP]'),
    (re.compile(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+'), '[EMAIL_REDACTED]'),
    (re.compile(r'AIza[0-9A-Za-z\-_]{35}'), '[API_KEY_REDACTED]'),
]


def sanitize_for_ai(text: str) -> str:
    """Strip credentials, API keys, emails, and internal IPs before calling Gemini."""
    if not text:
        return ''
    cleaned = text
    for pattern, repl in SENSITIVE_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    return cleaned


# ── Local Rule-Based Fallback Knowledge Base ──────────────────────────────────

FALLBACK_RULES = [
    {
        'keywords': ['telnet', 'port 23'],
        'ar': '1. تعطيل خدمة Telnet فوراً عبر إعدادات النظام.\n2. تفعيل بروتوكول SSH المشفر (المنفذ 22) مع مصادقة المفاتيح.\n3. حظر المنفذ 23 في جدار الحماية.',
        'en': '1. Disable Telnet immediately.\n2. Enable encrypted SSH (port 22) with key-based authentication.\n3. Block port 23 at the firewall.',
        'priority': 1,
    },
    {
        'keywords': ['ftp', 'port 21'],
        'ar': '1. إيقاف خدمة FTP غير المشفرة.\n2. استبدالها ببروتوكول SFTP أو FTPS.\n3. تقييد الوصول للخادم عبر عناوين IP المصرح بها فقط.',
        'en': '1. Disable plaintext FTP service.\n2. Migrate to SFTP or FTPS.\n3. Restrict file transfer access to trusted IP addresses.',
        'priority': 2,
    },
    {
        'keywords': ['3389', 'rdp', 'vnc', '5900', 'smb', '445', 'remote management'],
        'ar': '1. إغلاق منفذ الإدارة عن بُعد عن الإنترنت العام.\n2. فرض الاتصال عبر شبكة خاصة افتراضية (VPN) ومصادقة متعددة العوامل (MFA).\n3. تفعيل قفل الحساب بعد محاولات الدخول الفاشلة.',
        'en': '1. Close remote management port from public internet exposure.\n2. Require VPN and Multi-Factor Authentication (MFA).\n3. Enable account lockout policies.',
        'priority': 1,
    },
    {
        'keywords': ['database', 'mysql', 'postgresql', 'mongodb', 'redis', '3306', '5432', '27017', '6379'],
        'ar': '1. تقييد خدمة قاعدة البيانات لتستمع على الشبكة المحلية فقط (127.0.0.1 أو الشبكة الخاصة).\n2. حظر المنفذ في جدار الحماية الخارجي.\n3. تفعيل التشفير وكلمات المرور القوية لقاعدة البيانات.',
        'en': '1. Bind the database service to localhost or private VPC subnet only.\n2. Block external firewall access to the database port.\n3. Enforce TLS and strong database credentials.',
        'priority': 1,
    },
    {
        'keywords': ['ssl', 'tls', 'heartbleed', 'certificate', 'cipher'],
        'ar': '1. تعطيل بروتوكولات SSLv3 وTLS 1.0 وTLS 1.1.\n2. تفعيل TLS 1.2 وTLS 1.3 مع خوارزميات تشفير حديثة.\n3. تحديث شهادة SSL والمكتبات الأمنية (OpenSSL).',
        'en': '1. Disable SSLv3, TLS 1.0, and TLS 1.1.\n2. Enable TLS 1.2/1.3 with strong AEAD cipher suites.\n3. Renew SSL certificates and update OpenSSL.',
        'priority': 2,
    },
    {
        'keywords': ['header', 'x-frame-options', 'x-content-type', 'hsts', 'csp', 'cookie'],
        'ar': '1. إضافة ترويسات الأمان الأساسية في خادم الويب (X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security, Content-Security-Policy).\n2. تفعيل سمات HttpOnly وSecure وSameSite لملفات تعريف الارتباط.',
        'en': '1. Configure security headers on your web server (X-Frame-Options, X-Content-Type-Options, HSTS, CSP).\n2. Set HttpOnly, Secure, and SameSite flags on cookies.',
        'priority': 3,
    },
    {
        'keywords': ['directory listing', 'directory', 'index of'],
        'ar': '1. تعطيل عرض محتويات المجلدات (Options -Indexes في Apache أو autoindex off في Nginx).\n2. التأكد من وجود ملف فهرس افتراضي أو منع الوصول المباشر.',
        'en': '1. Disable directory indexing (Options -Indexes in Apache or autoindex off in Nginx).\n2. Ensure default index files or strict access rules are in place.',
        'priority': 3,
    },
    {
        'keywords': ['version disclosure', 'banner', 'outdated', 'server leaks'],
        'ar': '1. إخفاء رقم إصدار الخدمة في ترويسات الخادم (ServerTokens Prod في Apache أو server_tokens off في Nginx).\n2. ترقية البرمجيات إلى أحدث إصدار مستقر ومدعوم أمنياً.',
        'en': '1. Suppress software version banners (ServerTokens Prod / server_tokens off).\n2. Upgrade the service to the latest supported security release.',
        'priority': 4,
    },
    {
        'keywords': ['sql injection', 'xss', 'csrf', 'traversal', 'rce', 'injection', '.env', '.git', 'phpinfo'],
        'ar': '1. معالجة المدخلات والتحقق منها باستخدام الاستعلامات المعلمية (Parameterized Queries) وترشيح المخرجات.\n2. إزالة الملفات الحساسة والمكشوفة (.env, .git, phpinfo) وحظر الوصول إليها فوراً.\n3. تطبيق جدار حماية تطبيقات الويب (WAF).',
        'en': '1. Validate and sanitize all user inputs using parameterized queries and output encoding.\n2. Immediately remove or block access to sensitive exposed paths (.env, .git, phpinfo).\n3. Deploy a Web Application Firewall (WAF).',
        'priority': 1,
    },
]

DEFAULT_FALLBACK = {
    'ar': '1. مراجعة تفاصيل الثغرة وتأثيرها مع فريق تقنية المعلومات.\n2. تطبيق آخر التحديثات الأمنية من المورد الرسمي أو مرجع CVE.\n3. تقليل سطح الهجوم وتقييد الوصول عبر جدار الحماية.',
    'en': '1. Review the finding details and business impact with your IT security team.\n2. Apply official vendor security patches or CVE mitigations.\n3. Harden service configuration and restrict firewall access.',
    'priority': 4,
}

SEVERITY_EXPLANATIONS = {
    'critical': {
        'ar': 'خطورة حرجة: قد تسمح للمهاجم بالسيطرة الكاملة أو تسريب بيانات حساسة بشكل فوري، وتتطلب تدخلاً عاجلاً.',
        'en': 'Critical Risk: Could allow immediate system compromise or severe data breach; requires urgent remediation.',
    },
    'high': {
        'ar': 'خطورة عالية: تمثل ثغرة مؤثرة قد يستغلها المهاجم للوصول غير المصرح به أو تعطيل الخدمة.',
        'en': 'High Risk: Significant weakness that can lead to unauthorized access or service disruption.',
    },
    'medium': {
        'ar': 'خطورة متوسطة: تزيد من سطح الهجوم أو تكشف معلومات مساعدة، ويُوصى بمعالجتها ضمن خطة الصيانة القريبة.',
        'en': 'Medium Risk: Increases attack surface or leaks useful metadata; address in the upcoming maintenance cycle.',
    },
    'low': {
        'ar': 'خطورة منخفضة: ملاحظة تحسينية تساهم في تعزيز صلابة النظام وتقليل المعلومات المكشوفة.',
        'en': 'Low Risk: Hardening opportunity to reduce information exposure and improve security posture.',
    },
    'info': {
        'ar': 'ملاحظة معلوماتية: لا تمثل ثغرة مباشرة ولكنها توضح إعدادات الخدمة.',
        'en': 'Informational: Not a direct vulnerability, provides service visibility.',
    },
}


class FallbackEngine:
    """Local rule-based recommendation engine — zero external dependencies."""

    def get_recommendation(self, vulnerability) -> dict:
        combined = f"{vulnerability.title} {vulnerability.description} {vulnerability.affected_service}".lower()
        matched = DEFAULT_FALLBACK
        for rule in FALLBACK_RULES:
            if any(kw in combined for kw in rule['keywords']):
                matched = rule
                break

        sev_exp = SEVERITY_EXPLANATIONS.get(vulnerability.severity, SEVERITY_EXPLANATIONS['medium'])
        return {
            'recommendation_ar': matched['ar'],
            'recommendation_en': matched['en'],
            'explanation_ar': sev_exp['ar'],
            'explanation_en': sev_exp['en'],
            'priority': matched['priority'],
            'source': 'fallback',
        }

    def get_executive_summary(self, scan_job, score: float, vulnerabilities: list, language: str = 'ar') -> str:
        critical = sum(1 for v in vulnerabilities if v.severity == 'critical')
        high = sum(1 for v in vulnerabilities if v.severity == 'high')
        medium = sum(1 for v in vulnerabilities if v.severity == 'medium')
        low = sum(1 for v in vulnerabilities if v.severity == 'low')
        total = critical + high + medium + low

        if language == 'ar':
            urgency = (
                "يُوصى بالتعامل الفوري مع الثغرات الحرجة والعالية وفق جدول الأولويات."
                if (critical + high) > 0
                else "الوضع الأمني العام مستقر مع التوصية بمعالجة الملاحظات المتبقية."
            )
            return (
                f"أُجري تقييم أمني للأصل الرقمي ({scan_job.asset.name}) بتاريخ "
                f"{scan_job.created_at.strftime('%Y-%m-%d')} باستخدام مستوى الفحص ({scan_job.get_scan_type_display()}). "
                f"أسفرت عملية التحليل وإزالة التكرار عن رصد {total} ثغرة فريدة: "
                f"{critical} حرجة، {high} عالية، {medium} متوسطة، و{low} منخفضة. "
                f"حقّق الأصل درجة أمان تبلغ {score:.1f} من 100. {urgency}"
            )
        urgency = (
            "Immediate action is recommended for critical and high severity findings."
            if (critical + high) > 0
            else "Overall security posture is stable; continue addressing remaining findings."
        )
        return (
            f"A security assessment was performed on asset ({scan_job.asset.name}) on "
            f"{scan_job.created_at.strftime('%Y-%m-%d')} ({scan_job.get_scan_type_display()}). "
            f"Normalization and deduplication identified {total} unique vulnerabilities: "
            f"{critical} Critical, {high} High, {medium} Medium, and {low} Low. "
            f"The achieved Security Score is {score:.1f}/100. {urgency}"
        )


class GeminiEngine:
    """Google Gemini API integration with strict 10s timeout & sanitization."""

    def __init__(self):
        self.api_key = getattr(settings, 'GEMINI_API_KEY', '')
        self.model_name = getattr(settings, 'GEMINI_MODEL', 'gemini-1.5-flash')
        self.timeout = getattr(settings, 'GEMINI_TIMEOUT', 10)
        self._client = None

    def is_available(self) -> bool:
        return bool(self.api_key)

    def _get_client(self):
        if not self._client:
            try:
                from google import genai
                self._client = ('new', genai.Client(api_key=self.api_key))
            except ImportError:
                import google.generativeai as genai_legacy
                genai_legacy.configure(api_key=self.api_key)
                self._client = ('legacy', genai_legacy.GenerativeModel(self.model_name))
        return self._client

    def _call_with_timeout(self, prompt: str) -> str:
        mode, client = self._get_client()
        result = [None]
        error = [None]

        def worker():
            try:
                if mode == 'new':
                    response = client.models.generate_content(
                        model=self.model_name,
                        contents=prompt,
                    )
                else:
                    response = client.generate_content(prompt)
                result[0] = getattr(response, 'text', '')
            except Exception as exc:
                error[0] = exc

        t = threading.Thread(target=worker, daemon=True)
        t.start()
        t.join(timeout=self.timeout)

        if t.is_alive():
            raise TimeoutError(f"Gemini API timed out after {self.timeout}s")
        if error[0]:
            raise error[0]
        if not result[0]:
            raise ValueError("Empty response from Gemini API")
        return result[0]

    def get_bilingual_recommendation(self, vulnerability) -> dict:
        """Request both Arabic and English explanation + remediation in one sanitized JSON call."""
        safe_title = sanitize_for_ai(vulnerability.title[:200])
        safe_desc = sanitize_for_ai(vulnerability.description[:350])
        safe_service = sanitize_for_ai(vulnerability.affected_service or 'Unknown')

        prompt = f"""
You are a cybersecurity vulnerability assessment advisor.
Analyze this finding and respond strictly in valid JSON (no markdown fences) with Arabic and English explanations and actionable remediation steps.
IMPORTANT: Never include passwords, API keys, secrets, or internal IP addresses.

Finding:
- Title: {safe_title}
- Severity: {vulnerability.severity}
- Service: {safe_service}
- Port: {vulnerability.affected_port or 'N/A'}
- CVE: {vulnerability.cve_id or 'N/A'}
- Description: {safe_desc}

Return JSON with exact keys:
{{
  "explanation_ar": "...",
  "explanation_en": "...",
  "recommendation_ar": "1. ...\\n2. ...",
  "recommendation_en": "1. ...\\n2. ...",
  "priority": 1
}}
"""
        raw = self._call_with_timeout(prompt).strip()
        if raw.startswith('```'):
            parts = raw.split('```')
            raw = parts[1] if len(parts) > 1 else raw
            if raw.startswith('json'):
                raw = raw[4:]
        data = json.loads(raw.strip())
        return {
            'explanation_ar': data.get('explanation_ar', ''),
            'explanation_en': data.get('explanation_en', ''),
            'recommendation_ar': data.get('recommendation_ar', ''),
            'recommendation_en': data.get('recommendation_en', ''),
            'priority': int(data.get('priority', 3)),
            'source': 'gemini',
        }

    def get_executive_summary(self, scan_job, score: float, vulnerabilities: list, language: str = 'ar') -> str:
        counts = {
            'critical': sum(1 for v in vulnerabilities if v.severity == 'critical'),
            'high': sum(1 for v in vulnerabilities if v.severity == 'high'),
            'medium': sum(1 for v in vulnerabilities if v.severity == 'medium'),
            'low': sum(1 for v in vulnerabilities if v.severity == 'low'),
        }
        safe_asset_name = sanitize_for_ai(scan_job.asset.name)
        lang_req = "in clear professional Arabic" if language == 'ar' else "in clear professional English"
        prompt = f"""
Write a concise 2-paragraph executive summary {lang_req} for a cybersecurity assessment report.
Asset Name: {safe_asset_name}
Scan Level: {scan_job.scan_type}
Security Score: {score:.1f}/100
Findings Count: {counts}
Focus on business risk and remediation priorities. Do not include IP addresses, credentials, or keys.
"""
        return self._call_with_timeout(prompt).strip()


class AIEngine:
    """Main AI orchestrator — tries Gemini (<=10s), automatically falls back to local rules."""

    def __init__(self):
        self.gemini = GeminiEngine()
        self.fallback = FallbackEngine()

    def status(self) -> dict:
        return {
            'gemini_configured': self.gemini.is_available(),
            'fallback_ready': True,
            'timeout_seconds': self.gemini.timeout,
            'model': self.gemini.model_name,
        }

    def enrich_vulnerabilities(self, vulnerabilities: list) -> str:
        """Populate AI explanations, recommendations, and priorities. Returns engine used."""
        used = 'fallback'
        for vuln in vulnerabilities:
            data = None
            if self.gemini.is_available():
                try:
                    data = self.gemini.get_bilingual_recommendation(vuln)
                    used = 'gemini'
                except Exception as exc:
                    logger.warning(f"Gemini fallback triggered for vuln {vuln.id}: {exc}")

            if not data:
                data = self.fallback.get_recommendation(vuln)

            vuln.ai_explanation = data.get('explanation_en', '')
            vuln.ai_explanation_ar = data.get('explanation_ar', '')
            vuln.ai_recommendation = data.get('recommendation_en', '')
            vuln.ai_recommendation_ar = data.get('recommendation_ar', '')
            vuln.ai_priority = data.get('priority', 3)
            vuln.ai_source = data.get('source', 'fallback')
            vuln.save(update_fields=[
                'ai_explanation', 'ai_explanation_ar',
                'ai_recommendation', 'ai_recommendation_ar',
                'ai_priority', 'ai_source',
            ])
        return used

    def get_executive_summary(self, scan_job, score: float, vulnerabilities: list, language: str = 'ar') -> tuple[str, str]:
        """Returns (summary_text, engine_used)."""
        if self.gemini.is_available():
            try:
                text = self.gemini.get_executive_summary(scan_job, score, vulnerabilities, language)
                if text:
                    return text, 'gemini'
            except Exception as exc:
                logger.warning(f"Gemini executive summary fallback triggered: {exc}")
        return self.fallback.get_executive_summary(scan_job, score, vulnerabilities, language), 'fallback'
