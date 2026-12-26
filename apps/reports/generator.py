"""
ShieldHub — Report Generator (PDF via ReportLab + Structured JSON)
Supports Arabic & English with Unicode TTF font registration & RTL reshaping when available.
"""
import io
import os
import json
from datetime import datetime
from pathlib import Path
from django.db import models
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.lib import colors
from reportlab.lib.enums import TA_RIGHT, TA_LEFT, TA_CENTER
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak
)


# ── Color Palette ─────────────────────────────────────────────────────────────
NAVY = colors.HexColor('#0D1B2A')
TEAL = colors.HexColor('#00C9A7')
WHITE = colors.white
LIGHT_GRAY = colors.HexColor('#F5F7FA')
GRAY = colors.HexColor('#8B9BAB')
DANGER = colors.HexColor('#FF4757')
WARNING = colors.HexColor('#FFA502')
YELLOW = colors.HexColor('#ECCC68')
SUCCESS = colors.HexColor('#2ED573')
DARK_GRAY = colors.HexColor('#4A5568')

SEVERITY_COLORS = {
    'critical': DANGER,
    'high': WARNING,
    'medium': YELLOW,
    'low': SUCCESS,
    'info': GRAY,
}

SEVERITY_LABELS_AR = {
    'critical': 'حرج',
    'high': 'عالٍ',
    'medium': 'متوسط',
    'low': 'منخفض',
    'info': 'معلوماتي',
}


def _register_unicode_fonts() -> tuple[str, str]:
    """Register Unicode TTF font capable of Arabic + Latin glyphs if available."""
    font_candidates = [
        ('SHFont', r'C:\Windows\Fonts\tahoma.ttf', r'C:\Windows\Fonts\tahomabd.ttf'),
        ('SHFont', r'C:\Windows\Fonts\arial.ttf', r'C:\Windows\Fonts\arialbd.ttf'),
        ('SHFont', '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf', '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'),
    ]
    for name, reg_path, bold_path in font_candidates:
        if os.path.exists(reg_path):
            try:
                if name not in pdfmetrics.getRegisteredFontNames():
                    pdfmetrics.registerFont(TTFont(name, reg_path))
                bold_name = f"{name}-Bold"
                if os.path.exists(bold_path) and bold_name not in pdfmetrics.getRegisteredFontNames():
                    pdfmetrics.registerFont(TTFont(bold_name, bold_path))
                    return name, bold_name
                return name, name
            except Exception:
                continue
    return 'Helvetica', 'Helvetica-Bold'


def shape_text(text: str, is_arabic: bool = False, max_chars: int = 76) -> str:
    """
    Apply Arabic reshaping + BiDi ordering safely line-by-line BEFORE ReportLab wraps
    the paragraph, preventing reversed top-to-bottom line ordering on multi-line Arabic text.
    """
    if not text:
        return ''
    import textwrap
    from xml.sax.saxutils import escape as xml_escape

    raw = str(text)
    if not is_arabic:
        return xml_escape(raw).replace('\n', '<br/>')
    try:
        import arabic_reshaper
        from bidi.algorithm import get_display

        shaped_lines = []
        for para_line in raw.splitlines():
            para_line = para_line.strip()
            if not para_line:
                shaped_lines.append('')
                continue
            wrapped = textwrap.wrap(para_line, width=max_chars, break_long_words=False, break_on_hyphens=False) or [para_line]
            for seg in wrapped:
                shaped = get_display(arabic_reshaper.reshape(seg))
                shaped_lines.append(xml_escape(shaped))
        return '<br/>'.join(shaped_lines)
    except ImportError:
        return xml_escape(raw).replace('\n', '<br/>')


class ShieldHubReportGenerator:
    """Generates professional PDF and JSON security assessment reports."""

    def __init__(self, scan_job, language='ar'):
        self.scan_job = scan_job
        self.language = language
        self.is_arabic = language == 'ar'
        self.font_regular, self.font_bold = _register_unicode_fonts()
        self.styles = getSampleStyleSheet()
        self._setup_styles()

    def _ar(self, text: str) -> str:
        return shape_text(text, is_arabic=self.is_arabic)

    def _setup_styles(self):
        alignment = TA_RIGHT if self.is_arabic else TA_LEFT

        self.h2 = ParagraphStyle(
            'SH_H2',
            fontSize=14,
            textColor=NAVY,
            spaceBefore=12,
            spaceAfter=6,
            fontName=self.font_bold,
            alignment=alignment,
        )
        self.body = ParagraphStyle(
            'SH_Body',
            fontSize=10,
            textColor=DARK_GRAY,
            leading=16,
            fontName=self.font_regular,
            alignment=alignment,
        )
        self.small = ParagraphStyle(
            'SH_Small',
            fontSize=8,
            textColor=GRAY,
            fontName=self.font_regular,
            alignment=alignment,
        )

    def generate_json(self, output_path: str = None) -> bytes:
        """Generate structured JSON report including all required sections."""
        from apps.results.models import Vulnerability

        org = self.scan_job.organization
        asset = self.scan_job.asset
        score_obj = getattr(self.scan_job, 'security_score', None)
        vulns = Vulnerability.objects.filter(scan_job=self.scan_job)

        payload = {
            'platform': 'ShieldHub',
            'report_version': '1.0',
            'generated_at': datetime.utcnow().isoformat() + 'Z',
            'language': self.language,
            'organization': {
                'id': str(org.id),
                'name': org.name,
                'industry': org.get_industry_display(),
                'country': org.country,
                'contact_email': org.contact_email,
            },
            'asset': {
                'id': str(asset.id),
                'name': asset.name,
                'type': asset.asset_type,
                'target': asset.target,
                'verification_status': asset.verification_status,
            },
            'scan': {
                'id': str(self.scan_job.id),
                'scan_type': self.scan_job.scan_type,
                'status': self.scan_job.status,
                'tools_used': [
                    t for t, enabled in [
                        ('Nmap', self.scan_job.use_nmap),
                        ('Nikto', self.scan_job.use_nikto),
                    ] if enabled
                ],
                'started_at': self.scan_job.started_at.isoformat() if self.scan_job.started_at else None,
                'completed_at': self.scan_job.completed_at.isoformat() if self.scan_job.completed_at else None,
                'duration_seconds': self.scan_job.duration,
            },
            'security_score': {
                'score': score_obj.score if score_obj else None,
                'category': score_obj.category if score_obj else None,
                'previous_score': score_obj.previous_score if score_obj else None,
                'score_change': score_obj.score_change if score_obj else None,
                'counts': {
                    'critical': score_obj.critical_count if score_obj else 0,
                    'high': score_obj.high_count if score_obj else 0,
                    'medium': score_obj.medium_count if score_obj else 0,
                    'low': score_obj.low_count if score_obj else 0,
                    'info': score_obj.info_count if score_obj else 0,
                    'total': score_obj.total_vulnerabilities if score_obj else 0,
                },
                'breakdown': score_obj.score_breakdown if score_obj else [],
            },
            'executive_summary': (
                (score_obj.executive_summary_ar if self.is_arabic else score_obj.executive_summary_en)
                if score_obj else ''
            ),
            'vulnerabilities': [
                {
                    'id': str(v.id),
                    'title': (v.title_ar or v.title) if self.is_arabic else v.title,
                    'description': (v.description_ar or v.description) if self.is_arabic else v.description,
                    'severity': v.severity,
                    'source': v.source,
                    'cve_id': v.cve_id,
                    'affected_port': v.affected_port,
                    'affected_protocol': v.affected_protocol,
                    'affected_service': v.affected_service,
                    'affected_path': v.affected_path,
                    'cia_impact': {
                        'confidentiality': v.affects_confidentiality,
                        'integrity': v.affects_integrity,
                        'availability': v.affects_availability,
                        'multiplier': v.cia_multiplier,
                    },
                    'score_contribution': v.score_contribution,
                    'status': v.status,
                    'explanation': (v.ai_explanation_ar or v.ai_explanation) if self.is_arabic else v.ai_explanation,
                    'recommendation': (v.ai_recommendation_ar or v.ai_recommendation) if self.is_arabic else v.ai_recommendation,
                    'priority': v.ai_priority,
                    'ai_source': v.ai_source,
                }
                for v in vulns
            ],
        }

        json_bytes = json.dumps(payload, ensure_ascii=False, indent=2).encode('utf-8')
        if output_path:
            Path(output_path).parent.mkdir(parents=True, exist_ok=True)
            Path(output_path).write_bytes(json_bytes)
        return json_bytes

    def generate(self, output_path: str = None) -> bytes:
        """Generate the PDF report and return bytes."""
        buffer = io.BytesIO()

        doc = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            rightMargin=2*cm,
            leftMargin=2*cm,
            topMargin=2*cm,
            bottomMargin=2*cm,
        )

        story = []
        is_demo = getattr(self.scan_job.organization, 'contact_email', '').endswith('@demo.shieldhub.local')
        if is_demo:
            demo_msg = (
                "تقرير تجريبي – Demo – غير معتمد كتقييم أمني حقيقي"
                if self.is_arabic
                else "DEMO REPORT — Simulated Data — Not an Official Security Assessment"
            )
            demo_style = ParagraphStyle(
                'SH_DemoBanner',
                fontSize=11,
                textColor=colors.HexColor('#7C2D12'),
                fontName=self.font_bold,
                alignment=TA_CENTER,
            )
            banner_tbl = Table([[Paragraph(self._ar(demo_msg), demo_style)]], colWidths=[17 * cm])
            banner_tbl.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#FEF3C7')),
                ('BOX', (0, 0), (-1, -1), 1.5, colors.HexColor('#D97706')),
                ('TOPPADDING', (0, 0), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ]))
            story.append(banner_tbl)
            story.append(Spacer(1, 0.4 * cm))
        story += self._build_cover_page()
        story.append(PageBreak())
        story += self._build_summary_section()
        story += self._build_score_section()
        story += self._build_executive_summary()
        story += self._build_vulnerabilities_section()
        story += self._build_recommendations_section()
        story += self._build_comparison_section()
        story += self._build_footer_section()

        doc.build(story, onFirstPage=self._add_header_footer,
                  onLaterPages=self._add_header_footer)

        pdf_bytes = buffer.getvalue()
        buffer.close()

        if output_path:
            Path(output_path).parent.mkdir(parents=True, exist_ok=True)
            Path(output_path).write_bytes(pdf_bytes)

        return pdf_bytes

    def _add_header_footer(self, canvas, doc):
        canvas.saveState()
        width, height = A4

        canvas.setFillColor(NAVY)
        canvas.rect(0, height - 1.5*cm, width, 1.5*cm, fill=1, stroke=0)

        canvas.setFillColor(TEAL)
        canvas.setFont(self.font_bold, 11)
        canvas.drawString(1.5*cm, height - 1.0*cm, 'ShieldHub')

        canvas.setFillColor(WHITE)
        canvas.setFont(self.font_regular, 9)
        title = self._ar('تقرير تقييم الأمن السيبراني') if self.is_arabic else 'Cybersecurity Assessment Report'
        canvas.drawRightString(width - 1.5*cm, height - 1.0*cm, title)

        canvas.setFillColor(LIGHT_GRAY)
        canvas.rect(0, 0, width, 1.2*cm, fill=1, stroke=0)

        canvas.setFillColor(GRAY)
        canvas.setFont(self.font_regular, 8)
        canvas.drawString(1.5*cm, 0.4*cm, f'Generated: {datetime.now().strftime("%Y-%m-%d %H:%M")}')
        canvas.drawCentredString(width/2, 0.4*cm, f'Page {doc.page}')
        canvas.drawRightString(width - 1.5*cm, 0.4*cm, 'CONFIDENTIAL')

        canvas.restoreState()

    def _build_cover_page(self):
        elements = [Spacer(1, 2*cm)]

        logo_data = [[Paragraph('<b>ShieldHub</b>', ParagraphStyle(
            'Logo', fontSize=28, textColor=TEAL,
            alignment=TA_CENTER, fontName=self.font_bold
        ))]]
        logo_table = Table(logo_data, colWidths=[16*cm])
        logo_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), NAVY),
            ('ALIGN', (0,0), (-1,-1), 'CENTER'),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('PADDING', (0,0), (-1,-1), 20),
        ]))
        elements.append(logo_table)
        elements.append(Spacer(1, 0.5*cm))

        title = self._ar('تقرير تقييم الأمن السيبراني') if self.is_arabic else 'Cybersecurity Assessment Report'
        elements.append(Paragraph(f'<b>{title}</b>', ParagraphStyle(
            'CoverTitle', fontSize=18, textColor=NAVY, fontName=self.font_bold,
            alignment=TA_CENTER, spaceBefore=10, spaceAfter=5
        )))

        elements.append(HRFlowable(width='100%', thickness=2, color=TEAL))
        elements.append(Spacer(1, 1*cm))

        org = self.scan_job.organization
        asset = self.scan_job.asset
        scan_date = self.scan_job.created_at.strftime('%Y-%m-%d %H:%M')
        tools = ', '.join([t for t, e in [('Nmap', self.scan_job.use_nmap), ('Nikto', self.scan_job.use_nikto)] if e])

        info_data = [
            [self._ar('المنشأة:') if self.is_arabic else 'Organization:', self._ar(org.name)],
            [self._ar('الأصل المفحوص:') if self.is_arabic else 'Scanned Asset:', f"{self._ar(asset.name)} ({asset.target})"],
            [self._ar('نوع الفحص:') if self.is_arabic else 'Scan Level:', self._ar(self.scan_job.get_scan_type_display())],
            [self._ar('أدوات الفحص:') if self.is_arabic else 'Tools Used:', tools],
            [self._ar('تاريخ الفحص:') if self.is_arabic else 'Scan Date:', scan_date],
            [self._ar('رقم التقرير:') if self.is_arabic else 'Report ID:', str(self.scan_job.id)[:8].upper()],
        ]

        info_table = Table(info_data, colWidths=[5*cm, 11*cm])
        info_table.setStyle(TableStyle([
            ('FONTNAME', (0,0), (0,-1), self.font_bold),
            ('FONTNAME', (1,0), (1,-1), self.font_regular),
            ('FONTSIZE', (0,0), (-1,-1), 10),
            ('TEXTCOLOR', (0,0), (0,-1), NAVY),
            ('TEXTCOLOR', (1,0), (1,-1), DARK_GRAY),
            ('ROWBACKGROUNDS', (0,0), (-1,-1), [WHITE, LIGHT_GRAY]),
            ('PADDING', (0,0), (-1,-1), 8),
            ('GRID', (0,0), (-1,-1), 0.5, GRAY),
        ]))
        elements.append(info_table)
        return elements

    def _build_summary_section(self):
        from apps.results.models import Vulnerability
        elements = []

        title = self._ar('ملخص الفحص') if self.is_arabic else 'Scan Summary'
        elements.append(Paragraph(title, self.h2))
        elements.append(HRFlowable(width='100%', thickness=1, color=TEAL))
        elements.append(Spacer(1, 0.3*cm))

        vulns = Vulnerability.objects.filter(scan_job=self.scan_job)
        counts = {
            'critical': vulns.filter(severity='critical').count(),
            'high': vulns.filter(severity='high').count(),
            'medium': vulns.filter(severity='medium').count(),
            'low': vulns.filter(severity='low').count(),
        }

        card_data = [[
            self._severity_badge('critical', counts['critical']),
            self._severity_badge('high', counts['high']),
            self._severity_badge('medium', counts['medium']),
            self._severity_badge('low', counts['low']),
        ]]
        card_table = Table(card_data, colWidths=[4*cm]*4)
        card_table.setStyle(TableStyle([
            ('PADDING', (0,0), (-1,-1), 5),
            ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ]))
        elements.append(card_table)
        return elements

    def _severity_badge(self, severity: str, count: int):
        color = SEVERITY_COLORS.get(severity, GRAY)
        label = self._ar(SEVERITY_LABELS_AR.get(severity, severity)) if self.is_arabic else severity.upper()
        data = [
            [Paragraph(f'<b>{count}</b>', ParagraphStyle(
                f'Badge_{severity}', fontSize=18, textColor=WHITE, fontName=self.font_bold, alignment=TA_CENTER
            ))],
            [Paragraph(label, ParagraphStyle(
                f'BadgeLbl_{severity}', fontSize=9, textColor=WHITE, fontName=self.font_regular, alignment=TA_CENTER
            ))],
        ]
        t = Table(data, colWidths=[3.5*cm])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), color),
            ('ALIGN', (0,0), (-1,-1), 'CENTER'),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('PADDING', (0,0), (-1,-1), 8),
        ]))
        return t

    def _build_score_section(self):
        elements = []
        title = self._ar('درجة الأمان') if self.is_arabic else 'Security Score'
        elements.append(Paragraph(title, self.h2))
        elements.append(HRFlowable(width='100%', thickness=1, color=TEAL))
        elements.append(Spacer(1, 0.3*cm))

        try:
            score_obj = self.scan_job.security_score
            score = score_obj.score
            category = score_obj.category

            category_labels = {
                'excellent': (self._ar('ممتاز'), SUCCESS),
                'good': (self._ar('جيد'), TEAL),
                'warning': (self._ar('تحذير'), WARNING),
                'critical': (self._ar('خطر حرج'), DANGER),
            }
            cat_label, cat_color = category_labels.get(category, ('N/A', GRAY))

            score_data = [[
                Paragraph(f'<b>{score:.1f} / 100</b>', ParagraphStyle(
                    'Score', fontSize=28, textColor=NAVY, fontName=self.font_bold, alignment=TA_CENTER
                )),
                Paragraph(f'<b>{cat_label if self.is_arabic else category.upper()}</b>', ParagraphStyle(
                    'Category', fontSize=16, textColor=cat_color, fontName=self.font_bold, alignment=TA_CENTER
                )),
            ]]
            st = Table(score_data, colWidths=[8*cm, 8*cm])
            st.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,-1), LIGHT_GRAY),
                ('ALIGN', (0,0), (-1,-1), 'CENTER'),
                ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
                ('PADDING', (0,0), (-1,-1), 16),
                ('GRID', (0,0), (-1,-1), 0.5, GRAY),
            ]))
            elements.append(st)
        except Exception:
            elements.append(Paragraph('Score not calculated.', self.body))
        return elements

    def _build_executive_summary(self):
        elements = []
        title = self._ar('الملخص التنفيذي') if self.is_arabic else 'Executive Summary'
        elements.append(Paragraph(title, self.h2))
        elements.append(HRFlowable(width='100%', thickness=1, color=TEAL))
        elements.append(Spacer(1, 0.3*cm))

        summary = ''
        try:
            score_obj = self.scan_job.security_score
            summary = score_obj.executive_summary_ar if self.is_arabic else score_obj.executive_summary_en
            if not summary:
                from apps.ai_engine.engine import AIEngine
                from apps.results.models import Vulnerability
                vulns = list(Vulnerability.objects.filter(scan_job=self.scan_job))
                summary, _ = AIEngine().get_executive_summary(
                    self.scan_job, score_obj.score, vulns, self.language
                )
        except Exception:
            summary = f"Security assessment report for {self.scan_job.asset.name}."

        elements.append(Paragraph(self._ar(summary), self.body))
        return elements

    def _build_vulnerabilities_section(self):
        from apps.results.models import Vulnerability
        elements = []

        title = self._ar('الثغرات المكتشفة') if self.is_arabic else 'Discovered Vulnerabilities'
        elements.append(Paragraph(title, self.h2))
        elements.append(HRFlowable(width='100%', thickness=1, color=TEAL))
        elements.append(Spacer(1, 0.3*cm))

        vulns = Vulnerability.objects.filter(
            scan_job=self.scan_job
        ).exclude(severity='info').order_by(
            models.Case(
                models.When(severity='critical', then=0),
                models.When(severity='high', then=1),
                models.When(severity='medium', then=2),
                models.When(severity='low', then=3),
                default=4,
                output_field=models.IntegerField()
            )
        )

        if not vulns.exists():
            elements.append(Paragraph(
                self._ar('لم يتم اكتشاف ثغرات.') if self.is_arabic else 'No vulnerabilities found.',
                self.body
            ))
            return elements

        headers = (
            [self._ar('#'), self._ar('الثغرة'), self._ar('الخطورة'), self._ar('المنفذ'), self._ar('المصدر')]
            if self.is_arabic else ['#', 'Vulnerability', 'Severity', 'Port', 'Source']
        )

        rows = [[Paragraph(h, ParagraphStyle(
            'TableHdr', fontSize=9, textColor=WHITE,
            fontName=self.font_bold, alignment=TA_CENTER
        )) for h in headers]]

        for i, vuln in enumerate(vulns, 1):
            sev_color = SEVERITY_COLORS.get(vuln.severity, GRAY)
            sev_label = self._ar(SEVERITY_LABELS_AR.get(vuln.severity, vuln.severity)) if self.is_arabic else vuln.severity.upper()
            v_title = (vuln.title_ar or vuln.title) if self.is_arabic else vuln.title

            rows.append([
                Paragraph(str(i), self.small),
                Paragraph(self._ar(v_title[:90]), self.small),
                Paragraph(f'<b>{sev_label}</b>', ParagraphStyle(
                    f'Sev_{vuln.severity}', fontSize=8, textColor=sev_color,
                    fontName=self.font_bold, alignment=TA_CENTER
                )),
                Paragraph(str(vuln.affected_port or '-'), self.small),
                Paragraph(vuln.source.upper(), self.small),
            ])

        t = Table(rows, colWidths=[1*cm, 9.5*cm, 2*cm, 1.5*cm, 2*cm])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), NAVY),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [WHITE, LIGHT_GRAY]),
            ('GRID', (0,0), (-1,-1), 0.3, GRAY),
            ('ALIGN', (0,0), (-1,-1), 'CENTER'),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('PADDING', (0,0), (-1,-1), 5),
        ]))
        elements.append(t)
        return elements

    def _get_attacker_impact(self, vuln) -> str:
        """Return clear executive-level defensive explanation of what an attacker could gain if left unpatched."""
        text = f"{vuln.title} {vuln.title_ar} {vuln.description}".lower()
        port = vuln.affected_port
        if any(k in text for k in ['database', 'قاعدة بيانات', 'mysql', 'postgres', 'mongo', 'redis']) or port in (3306, 5432, 1433, 27017, 6379):
            return (
                "قد يحاول المهاجم تنفيذ تخمين آلي لكلمات المرور أو استغلال ثغرات إصدار قديم للوصول غير المصرح به لبيانات المنشأة أو تعطيل الخدمة."
                if self.is_arabic else
                "An attacker could attempt automated credential brute-forcing or exploit outdated database versions to gain unauthorized data access or disrupt availability."
            )
        if any(k in text for k in ['version disclosure', 'كشف إصدار', 'banner', 'server']):
            return (
                "يساعد كشف رقم الإصدار المهاجم في مرحلة جمع المعلومات (Reconnaissance) لتحديد الثغرات المنشورة عالمياً (CVEs) الخاصة بهذا الإصدار إن لم يكن محدّثاً."
                if self.is_arabic else
                "Exposing exact software versions aids attackers during reconnaissance to match known published CVEs if the service is unpatched."
            )
        if any(k in text for k in ['x-frame', 'clickjacking', 'csp', 'content-security-policy', 'hsts', 'header', 'ترويسة']):
            return (
                "قد يُستغل غياب ترويسات الأمان في هجمات تستهدف الزوار مثل النقر المخادع (Clickjacking) أو حقن النصوص (XSS) أو خفض مستوى الاتصال الآمن."
                if self.is_arabic else
                "Missing browser security headers can expose users to Clickjacking, Cross-Site Scripting (XSS), or protocol downgrade attacks."
            )
        if any(k in text for k in ['ssl', 'tls', 'cipher', 'heartbleed', 'poodle', 'شهادة']):
            return (
                "قد يسمح ضعف إعدادات التشفير بالتنصت على البيانات المنقولة أو اعتراض الجلسات عبر هجمات الوسيط (Man-in-the-Middle)."
                if self.is_arabic else
                "Weak TLS/SSL configurations may allow traffic interception or session compromise via Man-in-the-Middle attacks."
            )
        if any(k in text for k in ['telnet', 'ftp', 'unencrypted', 'غير مشفر']) or port in (21, 23):
            return (
                "يمرّر البروتوكول غير المشفر أسماء المستخدمين وكلمات المرور كنص واضح، مما يتيح التقاطها على الشبكة والاستيلاء على الحسابات."
                if self.is_arabic else
                "Unencrypted protocols transmit credentials in cleartext, allowing network eavesdropping and account takeover."
            )
        if any(k in text for k in ['ssh', 'rdp', 'admin', 'إدارة']) or port in (22, 3389):
            return (
                "تعرّض منافذ الإدارة المكشوفة الخادم لهجمات تخمين كلمات المرور المستمرة ومحاولات السيطرة الكاملة على النظام."
                if self.is_arabic else
                "Exposed administrative ports attract continuous brute-force attacks aimed at full system compromise."
            )
        # Fallback based on CIA impact
        impacts = []
        if vuln.affects_confidentiality:
            impacts.append("كشف معلومات حساسة" if self.is_arabic else "unauthorized data disclosure")
        if vuln.affects_integrity:
            impacts.append("تعديل غير مصرح به للبيانات" if self.is_arabic else "unauthorized data modification")
        if vuln.affects_availability:
            impacts.append("تعطيل أو إبطاء الخدمة" if self.is_arabic else "service disruption")
        joined = "، ".join(impacts) if self.is_arabic else ", ".join(impacts)
        return (
            f"قد يستغل المهاجم هذه الثغرة للتأثير على أمان النظام عبر: {joined or 'جمع معلومات عن البنية التقنية'}."
            if self.is_arabic else
            f"If left unaddressed, an attacker could leverage this weakness toward: {joined or 'technical reconnaissance'}."
        )

    def _build_recommendations_section(self):
        from apps.results.models import Vulnerability
        elements = [PageBreak()]

        title = self._ar('التحليل الأمني وتوصيات المعالجة') if self.is_arabic else 'Security Impact & Recommendations'
        elements.append(Paragraph(title, self.h2))
        elements.append(HRFlowable(width='100%', thickness=1, color=TEAL))
        elements.append(Spacer(1, 0.3*cm))

        vulns = Vulnerability.objects.filter(
            scan_job=self.scan_job
        ).exclude(severity='info').order_by('ai_priority')[:20]

        for vuln in vulns:
            rec = vuln.ai_recommendation_ar if self.is_arabic else vuln.ai_recommendation
            if not rec:
                continue

            sev_color = SEVERITY_COLORS.get(vuln.severity, GRAY)
            v_title = (vuln.title_ar or vuln.title) if self.is_arabic else vuln.title
            sev_label = self._ar(SEVERITY_LABELS_AR.get(vuln.severity, vuln.severity)) if self.is_arabic else vuln.severity.upper()

            impact_heading = self._ar('الأثر الأمني المحتمل (ماذا يستفيد المهاجم):') if self.is_arabic else 'Potential Attacker Impact:'
            impact_body = self._ar(self._get_attacker_impact(vuln))
            rec_heading = self._ar('خطوات المعالجة الموصى بها:') if self.is_arabic else 'Recommended Remediation:'
            rec_html = self._ar(rec)

            detail_html = (
                f'<b>{impact_heading}</b><br/>{impact_body}<br/><br/>'
                f'<b>{rec_heading}</b><br/>{rec_html}'
            )

            vuln_data = [
                [
                    Paragraph(f'<b>{self._ar(v_title[:100])}</b>', ParagraphStyle(
                        'RecTitle', fontSize=10, textColor=NAVY, fontName=self.font_bold,
                        alignment=TA_RIGHT if self.is_arabic else TA_LEFT
                    )),
                    Paragraph(sev_label, ParagraphStyle(
                        'RecSev', fontSize=9, textColor=sev_color, fontName=self.font_bold, alignment=TA_CENTER
                    )),
                ],
                [Paragraph(detail_html, self.body), ''],
            ]
            rt = Table(vuln_data, colWidths=[13.5*cm, 2.5*cm])
            rt.setStyle(TableStyle([
                ('SPAN', (0,1), (1,1)),
                ('BACKGROUND', (0,0), (-1,0), LIGHT_GRAY),
                ('PADDING', (0,0), (-1,-1), 8),
                ('GRID', (0,0), (-1,-1), 0.3, GRAY),
                ('VALIGN', (0,0), (-1,-1), 'TOP'),
                ('LINEBELOW', (0,0), (-1,0), 1, sev_color),
            ]))
            elements.append(rt)
            elements.append(Spacer(1, 0.3*cm))

        return elements

    def _build_comparison_section(self):
        elements = []
        try:
            score_obj = self.scan_job.security_score
            if score_obj.score_change is None:
                return elements

            title = self._ar('مقارنة بالفحوصات السابقة') if self.is_arabic else 'Comparison with Previous Scans'
            elements.append(Paragraph(title, self.h2))
            elements.append(HRFlowable(width='100%', thickness=1, color=TEAL))
            elements.append(Spacer(1, 0.3*cm))

            prev = score_obj.previous_score
            curr = score_obj.score
            change = score_obj.score_change

            comp_data = [
                [
                    '',
                    self._ar('الفحص الحالي') if self.is_arabic else 'Current',
                    self._ar('السابق') if self.is_arabic else 'Previous',
                    self._ar('التغيير') if self.is_arabic else 'Change',
                ],
                ['Security Score', f'{curr:.1f}', f'{prev:.1f}', f'{"+" if change > 0 else ""}{change:.1f}'],
            ]
            ct = Table(comp_data, colWidths=[5*cm, 4*cm, 4*cm, 3*cm])
            ct.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), NAVY),
                ('TEXTCOLOR', (0,0), (-1,0), WHITE),
                ('FONTNAME', (0,0), (-1,0), self.font_bold),
                ('FONTNAME', (0,1), (-1,-1), self.font_regular),
                ('ROWBACKGROUNDS', (0,1), (-1,-1), [LIGHT_GRAY]),
                ('GRID', (0,0), (-1,-1), 0.3, GRAY),
                ('ALIGN', (0,0), (-1,-1), 'CENTER'),
                ('PADDING', (0,0), (-1,-1), 8),
                ('TEXTCOLOR', (3,1), (3,-1), SUCCESS if change >= 0 else DANGER),
            ]))
            elements.append(ct)
        except Exception:
            pass
        return elements

    def _build_footer_section(self):
        elements = [Spacer(1, 1*cm), HRFlowable(width='100%', thickness=1, color=TEAL), Spacer(1, 0.3*cm)]
        disclaimer_ar = self._ar(
            "تنويه: تم إعداد هذا التقرير بموجب تفويض صريح من المنشأة المذكورة. "
            "يُحظر استخدام نتائج هذا التقرير لأي أغراض هجومية أو غير قانونية."
        )
        disclaimer_en = (
            "Disclaimer: This report was prepared with explicit authorization from the named organization. "
            "Use of these findings for offensive or illegal purposes is strictly prohibited."
        )
        elements.append(Paragraph(disclaimer_ar if self.is_arabic else disclaimer_en, self.small))
        return elements
