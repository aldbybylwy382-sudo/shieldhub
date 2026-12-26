"""
ShieldHub — Enterprise Cybersecurity Report Generator v2.0 (PDF via ReportLab + JSON)
Features:
  - Dynamic full-bleed dark cybersecurity Cover Page (changes automatically per client/asset/date)
  - Supports both Detailed (14-section) and Executive Summary report modes
  - Native vector charts (Severity Distribution + CIA Triad Impact)
  - Line-by-line Arabic RTL reshaping (prevents reversed lines & broken letters)
  - Subtle ShieldHub watermark, running header/footer, page numbering, KeepTogether cards
  - 100% real database-backed findings (zero fabricated data)
"""
import io
import os
import json
import textwrap
from datetime import datetime
from xml.sax.saxutils import escape as xml_escape

from django.db import models
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import cm
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_RIGHT, TA_LEFT, TA_CENTER
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether
)
from reportlab.graphics.shapes import Drawing, Rect, String, Line


# ── Brand Palette (ShieldHub Dark Navy + Teal + Sky Blue + Green) ─────────────
NAVY = colors.HexColor('#0B1220')
NAVY_2 = colors.HexColor('#111C2E')
NAVY_3 = colors.HexColor('#1A2B45')
TEAL = colors.HexColor('#00C8D7')
SKY = colors.HexColor('#38BDF8')
GREEN = colors.HexColor('#2ED573')
WHITE = colors.white
LIGHT_BG = colors.HexColor('#F4F7FB')
BORDER = colors.HexColor('#CBD5E1')
MUTED = colors.HexColor('#64748B')
DARK_TEXT = colors.HexColor('#1E293B')

DANGER = colors.HexColor('#E11D48')
WARNING = colors.HexColor('#EA580C')
YELLOW = colors.HexColor('#CA8A04')
SUCCESS = colors.HexColor('#16A34A')
GRAY = colors.HexColor('#64748B')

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
    """Register Unicode TTF font capable of Arabic + Latin glyphs."""
    font_candidates = [
        ('SHFont', r'C:\Windows\Fonts\tahoma.ttf', r'C:\Windows\Fonts\tahomabd.ttf'),
        ('SHFont', r'C:\Windows\Fonts\arial.ttf', r'C:\Windows\Fonts\arialbd.ttf'),
        ('SHFont', '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf', '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'),
        ('SHFont', '/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf', '/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf'),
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


def shape_text(text: str, is_arabic: bool = False, max_chars: int = 74) -> str:
    """
    Apply Arabic reshaping + BiDi ordering line-by-line BEFORE ReportLab wraps
    the paragraph, preventing reversed top-to-bottom line order on multi-line text.
    """
    if not text:
        return ''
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
            wrapped = textwrap.wrap(
                para_line, width=max_chars, break_long_words=False, break_on_hyphens=False
            ) or [para_line]
            for seg in wrapped:
                shaped = get_display(arabic_reshaper.reshape(seg))
                shaped_lines.append(xml_escape(shaped))
        return '<br/>'.join(shaped_lines)
    except ImportError:
        return xml_escape(raw).replace('\n', '<br/>')


def shape_single_line(text: str, is_arabic: bool = False) -> str:
    """Shape a short single-line label for ReportLab Canvas / Drawing (no <br/>)."""
    if not text:
        return ''
    if not is_arabic:
        return str(text)
    try:
        import arabic_reshaper
        from bidi.algorithm import get_display
        return get_display(arabic_reshaper.reshape(str(text)))
    except ImportError:
        return str(text)


class ShieldHubReportGenerator:
    """Generates enterprise 14-section PDF (detailed or summary) and structured JSON reports."""

    VERSION = 'v2.0'

    def __init__(self, scan_job, language='ar', report_mode='detailed'):
        self.scan_job = scan_job
        self.language = language if language in ('ar', 'en') else 'ar'
        self.report_mode = report_mode if report_mode in ('detailed', 'summary') else 'detailed'
        self.is_arabic = self.language == 'ar'
        self.font_regular, self.font_bold = _register_unicode_fonts()
        self.styles = getSampleStyleSheet()
        self.is_demo = bool(
            getattr(scan_job.organization, 'contact_email', '').endswith('@demo.shieldhub.local')
        )
        self.report_code = f"SH-{str(scan_job.id)[:8].upper()}"
        self._setup_styles()

    def _ar(self, text: str, max_chars: int = 74) -> str:
        return shape_text(text, is_arabic=self.is_arabic, max_chars=max_chars)

    def _sl(self, text: str) -> str:
        return shape_single_line(text, is_arabic=self.is_arabic)

    def _setup_styles(self):
        align = TA_RIGHT if self.is_arabic else TA_LEFT
        self.h2 = ParagraphStyle(
            'SH_H2', fontSize=13.5, leading=20, textColor=NAVY,
            spaceBefore=12, spaceAfter=5, fontName=self.font_bold, alignment=align,
            keepWithNext=True,
        )
        self.h3 = ParagraphStyle(
            'SH_H3', fontSize=11, leading=16, textColor=colors.HexColor('#007B8A'),
            spaceBefore=8, spaceAfter=3, fontName=self.font_bold, alignment=align,
            keepWithNext=True,
        )
        self.body = ParagraphStyle(
            'SH_Body', fontSize=9.6, leading=15.5, textColor=DARK_TEXT,
            spaceAfter=5, fontName=self.font_regular, alignment=align,
        )
        self.cell = ParagraphStyle(
            'SH_Cell', fontSize=8.6, leading=13, textColor=DARK_TEXT,
            fontName=self.font_regular, alignment=align,
        )
        self.cell_c = ParagraphStyle(
            'SH_CellC', fontSize=8.6, leading=13, textColor=DARK_TEXT,
            fontName=self.font_regular, alignment=TA_CENTER,
        )
        self.cell_h = ParagraphStyle(
            'SH_CellH', fontSize=8.8, leading=13, textColor=WHITE,
            fontName=self.font_bold, alignment=TA_CENTER,
        )
        self.small = ParagraphStyle(
            'SH_Small', fontSize=8.2, leading=12.5, textColor=MUTED,
            fontName=self.font_regular, alignment=align,
        )

    def _section_header(self, num: int, title_ar: str, title_en: str):
        label = f"{num}. {title_ar}" if self.is_arabic else f"{num}. {title_en}"
        return [
            Paragraph(self._ar(label, max_chars=90), self.h2),
            HRFlowable(width='100%', thickness=1.2, color=TEAL),
            Spacer(1, 0.25 * cm),
        ]

    # ── Main Entrypoints ──────────────────────────────────────────────────────

    def generate(self, output_path: str = None) -> bytes:
        """Generate complete enterprise PDF report and return bytes."""
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            rightMargin=1.8 * cm,
            leftMargin=1.8 * cm,
            topMargin=2.2 * cm,
            bottomMargin=2.0 * cm,
            title=f"ShieldHub Report — {self.scan_job.asset.name}",
            author="ShieldHub Cybersecurity Platform",
        )

        # Page 1 is drawn entirely by _draw_cover_page; start content on Page 2
        story = [PageBreak()]

        # 2. Table of Contents
        story.extend(self._build_toc())
        story.append(Spacer(1, 0.4 * cm))

        # 3. Executive Summary + Report Guide
        story.extend(self._build_executive_summary())
        story.append(Spacer(1, 0.35 * cm))

        # 4. Target System Information & Discovered Ports
        story.extend(self._build_target_info())
        story.append(Spacer(1, 0.35 * cm))

        # 5. Methodology & Tools Used
        story.extend(self._build_methodology())
        story.append(PageBreak())

        # 6. Overall Security Score & Comparison
        story.extend(self._build_score_section())
        story.append(Spacer(1, 0.35 * cm))

        # 7. Statistics & Vector Charts
        story.extend(self._build_charts_section())
        story.append(Spacer(1, 0.35 * cm))

        # 8. Vulnerabilities Classified by Severity
        story.extend(self._build_vulnerabilities_table())

        # 9-12. Detailed Per-Vulnerability Cards (Full mode only)
        if self.report_mode == 'detailed':
            story.extend(self._build_detailed_vulnerability_cards())

        # 13. Prioritized Remediation Action Plan
        story.extend(self._build_remediation_plan())
        story.append(Spacer(1, 0.35 * cm))

        # 14. Conclusion & Final Assessment
        story.extend(self._build_conclusion())

        doc.build(
            story,
            onFirstPage=self._draw_cover_page,
            onLaterPages=self._draw_interior_chrome,
        )

        pdf_bytes = buffer.getvalue()
        buffer.close()

        if output_path:
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            with open(output_path, 'wb') as f:
                f.write(pdf_bytes)
        return pdf_bytes

    def generate_json(self, output_path: str = None) -> bytes:
        """Generate structured JSON report containing full real scan findings."""
        from apps.results.models import Vulnerability

        vulns = Vulnerability.objects.filter(scan_job=self.scan_job).exclude(severity='info')
        score_obj = getattr(self.scan_job, 'security_score', None)

        payload = {
            'platform': 'ShieldHub',
            'report_version': self.VERSION,
            'report_code': self.report_code,
            'report_mode': self.report_mode,
            'generated_at': datetime.now().isoformat(),
            'language': self.language,
            'is_demo': self.is_demo,
            'confidentiality': 'CONFIDENTIAL - AUTHORIZED USE ONLY',
            'organization': self.scan_job.organization.name,
            'asset': {
                'name': self.scan_job.asset.name,
                'target': self.scan_job.asset.target,
                'type': self.scan_job.asset.asset_type,
                'verified': self.scan_job.asset.is_verified,
            },
            'scan': {
                'id': str(self.scan_job.id),
                'type': self.scan_job.scan_type,
                'status': self.scan_job.status,
                'tools': [t for t, en in [('nmap', self.scan_job.use_nmap), ('nikto', self.scan_job.use_nikto)] if en],
                'started_at': self.scan_job.started_at.isoformat() if self.scan_job.started_at else None,
                'completed_at': self.scan_job.completed_at.isoformat() if self.scan_job.completed_at else None,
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
                },
                'executive_summary': (
                    score_obj.executive_summary_ar if self.is_arabic else score_obj.executive_summary_en
                ) if score_obj else '',
            },
            'vulnerabilities': [
                {
                    'id': str(v.id),
                    'title': v.title_ar if self.is_arabic and v.title_ar else v.title,
                    'severity': v.severity,
                    'source': v.source,
                    'port': v.affected_port,
                    'service': v.affected_service,
                    'cve_id': v.cve_id,
                    'description': v.description_ar if self.is_arabic and v.description_ar else v.description,
                    'impact': v.impact_summary_ar if self.is_arabic else v.impact_summary_en,
                    'cia': {
                        'confidentiality': v.affects_confidentiality,
                        'integrity': v.affects_integrity,
                        'availability': v.affects_availability,
                    },
                    'recommendation': v.ai_recommendation_ar if self.is_arabic else v.ai_recommendation,
                    'status': v.status,
                }
                for v in vulns
            ],
        }
        data = json.dumps(payload, ensure_ascii=False, indent=2).encode('utf-8')
        if output_path:
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            with open(output_path, 'wb') as f:
                f.write(data)
        return data

    # ── Page 1: Full-Bleed Dynamic Dark Tech Cover Page ───────────────────────

    def _draw_cover_page(self, canvas, doc):
        canvas.saveState()
        w, h = A4

        # 1. Deep Navy Full-Bleed Background
        canvas.setFillColor(NAVY)
        canvas.rect(0, 0, w, h, fill=1, stroke=0)

        # 2. Subtle Cybersecurity Grid Pattern
        canvas.setStrokeColor(colors.HexColor('#16243A'))
        canvas.setLineWidth(0.5)
        for gx in range(0, int(w), 36):
            canvas.line(gx, 0, gx, h)
        for gy in range(0, int(h), 36):
            canvas.line(0, gy, w, gy)

        # 3. Top Tech Accent Band & Geometric Glow
        canvas.setFillColor(NAVY_2)
        canvas.rect(0, h - 7.8 * cm, w, 7.8 * cm, fill=1, stroke=0)
        canvas.setFillColor(TEAL)
        canvas.rect(0, h - 0.35 * cm, w, 0.35 * cm, fill=1, stroke=0)
        canvas.setFillColor(SKY)
        canvas.rect(0, h - 7.86 * cm, w, 0.08 * cm, fill=1, stroke=0)

        # Decorative right/left vertical cyber stripe
        stripe_x = w - 0.55 * cm if self.is_arabic else 0
        canvas.setFillColor(TEAL)
        canvas.rect(stripe_x, 0, 0.55 * cm, h, fill=1, stroke=0)
        canvas.setFillColor(GREEN)
        canvas.rect(stripe_x, 0, 0.55 * cm, 5.2 * cm, fill=1, stroke=0)

        # 4. Vector ShieldHub Emblem
        cx = w - 3.0 * cm if self.is_arabic else 3.0 * cm
        cy = h - 3.0 * cm
        p = canvas.beginPath()
        p.moveTo(cx, cy + 1.15 * cm)
        p.lineTo(cx + 0.95 * cm, cy + 0.72 * cm)
        p.lineTo(cx + 0.85 * cm, cy - 0.45 * cm)
        p.lineTo(cx, cy - 1.1 * cm)
        p.lineTo(cx - 0.85 * cm, cy - 0.45 * cm)
        p.lineTo(cx - 0.95 * cm, cy + 0.72 * cm)
        p.close()
        canvas.setFillColor(NAVY_3)
        canvas.setStrokeColor(TEAL)
        canvas.setLineWidth(2.4)
        canvas.drawPath(p, fill=1, stroke=1)
        # Checkmark inside shield
        canvas.setStrokeColor(GREEN)
        canvas.setLineWidth(3.0)
        canvas.line(cx - 0.38 * cm, cy - 0.05 * cm, cx - 0.08 * cm, cy - 0.35 * cm)
        canvas.line(cx - 0.08 * cm, cy - 0.35 * cm, cx + 0.45 * cm, cy + 0.32 * cm)

        # Brand Name next to Shield
        canvas.setFillColor(WHITE)
        canvas.setFont(self.font_bold, 24)
        if self.is_arabic:
            canvas.drawRightString(w - 4.4 * cm, h - 2.9 * cm, "ShieldHub")
            canvas.setFillColor(TEAL)
            canvas.setFont(self.font_regular, 10.5)
            canvas.drawRightString(w - 4.4 * cm, h - 3.65 * cm, self._sl("منصة تقييم الأمن السيبراني وإدارة الثغرات"))
        else:
            canvas.drawString(4.4 * cm, h - 2.9 * cm, "ShieldHub")
            canvas.setFillColor(TEAL)
            canvas.setFont(self.font_regular, 10.5)
            canvas.drawString(4.4 * cm, h - 3.65 * cm, "Cybersecurity Assessment & Vulnerability Management")

        # 5. Main Report Title & Subtitle
        mode_lbl_ar = "تقرير تفصيلي شامل" if self.report_mode == 'detailed' else "تقرير تنفيذي مختصر"
        mode_lbl_en = "Comprehensive Detailed Report" if self.report_mode == 'detailed' else "Executive Summary Report"

        canvas.setFillColor(WHITE)
        canvas.setFont(self.font_bold, 26)
        if self.is_arabic:
            canvas.drawRightString(w - 2.0 * cm, h - 5.65 * cm, self._sl("تقرير تقييم الأمن السيبراني"))
            canvas.setFillColor(SKY)
            canvas.setFont(self.font_bold, 13)
            canvas.drawRightString(w - 2.0 * cm, h - 6.65 * cm, self._sl(f"{mode_lbl_ar}  |  الإصدار {self.VERSION}"))
        else:
            canvas.drawString(2.0 * cm, h - 5.65 * cm, "Cybersecurity Assessment Report")
            canvas.setFillColor(SKY)
            canvas.setFont(self.font_bold, 13)
            canvas.drawString(2.0 * cm, h - 6.65 * cm, f"{mode_lbl_en}  |  Version {self.VERSION}")

        # 6. Dynamic Score Highlight Pill
        score_obj = getattr(self.scan_job, 'security_score', None)
        score_val = f"{score_obj.score:.1f} / 100" if score_obj else "N/A"
        cat_map_ar = {'excellent': 'ممتاز', 'good': 'جيد', 'warning': 'تحذير', 'critical': 'خطر حرج'}
        cat_txt = cat_map_ar.get(score_obj.category, '—') if (score_obj and self.is_arabic) else (score_obj.category.upper() if score_obj else 'N/A')
        cat_col = {'excellent': GREEN, 'good': TEAL, 'warning': WARNING, 'critical': DANGER}.get(score_obj.category if score_obj else '', TEAL)

        card_x, card_w = 2.0 * cm, w - 4.0 * cm
        canvas.setFillColor(NAVY_2)
        canvas.setStrokeColor(cat_col)
        canvas.setLineWidth(1.6)
        canvas.roundRect(card_x, h - 12.2 * cm, card_w, 3.3 * cm, 10, fill=1, stroke=1)

        canvas.setFillColor(SKY)
        canvas.setFont(self.font_bold, 11)
        if self.is_arabic:
            canvas.drawRightString(card_x + card_w - 0.8 * cm, h - 9.75 * cm, self._sl("التقييم الأمني الإجمالي (Security Score)"))
            canvas.setFillColor(WHITE)
            canvas.setFont(self.font_bold, 28)
            canvas.drawRightString(card_x + card_w - 0.8 * cm, h - 11.25 * cm, score_val)
            canvas.setFillColor(cat_col)
            canvas.setFont(self.font_bold, 18)
            canvas.drawString(card_x + 0.9 * cm, h - 11.0 * cm, self._sl(cat_txt))
        else:
            canvas.drawString(card_x + 0.8 * cm, h - 9.75 * cm, "Overall Security Score")
            canvas.setFillColor(WHITE)
            canvas.setFont(self.font_bold, 28)
            canvas.drawString(card_x + 0.8 * cm, h - 11.25 * cm, score_val)
            canvas.setFillColor(cat_col)
            canvas.setFont(self.font_bold, 18)
            canvas.drawRightString(card_x + card_w - 0.9 * cm, h - 11.0 * cm, cat_txt)

        # 7. Dynamic Client & Target Metadata Box
        box_y, box_h = 5.4 * cm, 10.6 * cm
        canvas.setFillColor(NAVY_2)
        canvas.setStrokeColor(colors.HexColor('#243B5A'))
        canvas.setLineWidth(1)
        canvas.roundRect(card_x, box_y, card_w, box_h, 10, fill=1, stroke=1)

        tools = [t for t, en in [('Nmap', self.scan_job.use_nmap), ('Nikto', self.scan_job.use_nikto)] if en]
        scan_date = self.scan_job.created_at.strftime('%Y-%m-%d  %H:%M')
        scan_type_lbl = self.scan_job.get_scan_type_display()

        meta_rows = [
            ("اسم العميل / المؤسسة", self.scan_job.organization.name) if self.is_arabic else ("Client / Organization", self.scan_job.organization.name),
            ("الموقع / الخادم المستهدف", f"{self.scan_job.asset.name} ({self.scan_job.asset.target})") if self.is_arabic else ("Target Asset / Host", f"{self.scan_job.asset.name} ({self.scan_job.asset.target})"),
            ("نوع الفحص والأدوات", f"{scan_type_lbl} — {', '.join(tools) or 'Nmap'}") if self.is_arabic else ("Scan Profile & Tools", f"{scan_type_lbl} — {', '.join(tools) or 'Nmap'}"),
            ("تاريخ ووقت الفحص", scan_date) if self.is_arabic else ("Assessment Date & Time", scan_date),
            ("رقم التقرير والإصدار", f"{self.report_code}  ({self.VERSION})") if self.is_arabic else ("Report Reference & Version", f"{self.report_code}  ({self.VERSION})"),
        ]
        row_y = box_y + box_h - 1.55 * cm
        for lbl, val in meta_rows:
            canvas.setFillColor(TEAL)
            canvas.setFont(self.font_bold, 10)
            if self.is_arabic:
                canvas.drawRightString(card_x + card_w - 0.8 * cm, row_y, self._sl(lbl))
                canvas.setFillColor(WHITE)
                canvas.setFont(self.font_regular, 10.5)
                canvas.drawRightString(card_x + card_w - 0.8 * cm, row_y - 0.62 * cm, self._sl(str(val)[:68]))
            else:
                canvas.drawString(card_x + 0.8 * cm, row_y, lbl)
                canvas.setFillColor(WHITE)
                canvas.setFont(self.font_regular, 10.5)
                canvas.drawString(card_x + 0.8 * cm, row_y - 0.62 * cm, str(val)[:68])
            canvas.setStrokeColor(colors.HexColor('#1E324D'))
            canvas.setLineWidth(0.6)
            canvas.line(card_x + 0.7 * cm, row_y - 0.92 * cm, card_x + card_w - 0.7 * cm, row_y - 0.92 * cm)
            row_y -= 1.9 * cm

        # 8. Demo Banner (if Guest Demo)
        if self.is_demo:
            canvas.setFillColor(colors.HexColor('#B45309'))
            canvas.roundRect(card_x, 3.25 * cm, card_w, 1.15 * cm, 6, fill=1, stroke=0)
            canvas.setFillColor(WHITE)
            canvas.setFont(self.font_bold, 10)
            demo_txt = self._sl("تقرير تجريبي – Demo – غير معتمد كتقييم أمني حقيقي") if self.is_arabic else "DEMO REPORT — SIMULATED DATA — NOT AN OFFICIAL ASSESSMENT"
            canvas.drawCentredString(w / 2, 3.68 * cm, demo_txt)

        # 9. Confidential Footer Bar
        canvas.setFillColor(NAVY_3)
        canvas.rect(0, 0, w, 2.2 * cm, fill=1, stroke=0)
        canvas.setFillColor(TEAL)
        canvas.rect(0, 2.2 * cm, w, 0.08 * cm, fill=1, stroke=0)
        canvas.setFillColor(WHITE)
        canvas.setFont(self.font_bold, 11)
        conf_txt = self._sl("سري – للاستخدام المصرح به فقط") if self.is_arabic else "CONFIDENTIAL — FOR AUTHORIZED USE ONLY"
        canvas.drawCentredString(w / 2, 1.15 * cm, conf_txt)
        canvas.setFillColor(SKY)
        canvas.setFont(self.font_regular, 8.5)
        canvas.drawCentredString(w / 2, 0.55 * cm, f"ShieldHub Cybersecurity Platform  |  {self.report_code}  |  {datetime.now().strftime('%Y-%m-%d')}")

        canvas.restoreState()

    # ── Interior Running Header, Watermark & Footer ───────────────────────────

    def _draw_interior_chrome(self, canvas, doc):
        canvas.saveState()
        w, h = A4

        # Subtle diagonal ShieldHub watermark in page center
        canvas.saveState()
        canvas.translate(w / 2, h / 2)
        canvas.rotate(35)
        canvas.setFillColor(colors.HexColor('#E8EFF7'))
        canvas.setFont(self.font_bold, 64)
        canvas.drawCentredString(0, 0, "ShieldHub")
        canvas.restoreState()

        # Header bar
        canvas.setFillColor(NAVY)
        canvas.rect(0, h - 1.45 * cm, w, 1.45 * cm, fill=1, stroke=0)
        canvas.setFillColor(TEAL)
        canvas.rect(0, h - 1.52 * cm, w, 0.07 * cm, fill=1, stroke=0)

        canvas.setFillColor(WHITE)
        canvas.setFont(self.font_bold, 11)
        canvas.drawString(1.8 * cm, h - 0.95 * cm, "ShieldHub")
        canvas.setFillColor(SKY)
        canvas.setFont(self.font_regular, 8.5)
        hdr_title = self._sl("تقرير تقييم الأمن السيبراني") if self.is_arabic else "Cybersecurity Assessment Report"
        canvas.drawRightString(w - 1.8 * cm, h - 0.92 * cm, f"{hdr_title}  |  {self.report_code}")

        # Footer bar
        canvas.setStrokeColor(TEAL)
        canvas.setLineWidth(0.8)
        canvas.line(1.8 * cm, 1.35 * cm, w - 1.8 * cm, 1.35 * cm)
        canvas.setFillColor(MUTED)
        canvas.setFont(self.font_regular, 8)
        canvas.drawString(1.8 * cm, 0.8 * cm, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
        pg_lbl = self._sl(f"صفحة {doc.page}") if self.is_arabic else f"Page {doc.page}"
        canvas.drawCentredString(w / 2, 0.8 * cm, pg_lbl)
        conf_s = self._sl("سري – للاستخدام المصرح به فقط") if self.is_arabic else "CONFIDENTIAL"
        canvas.drawRightString(w - 1.8 * cm, 0.8 * cm, conf_s)

        canvas.restoreState()

    # ── Section 2: Table of Contents ──────────────────────────────────────────

    def _build_toc(self):
        elements = self._section_header(2, "جدول المحتويات", "Table of Contents")
        items = [
            ("1", "الغلاف الرئيسي وبيانات التقرير", "Cover Page & Report Metadata"),
            ("2", "جدول المحتويات", "Table of Contents"),
            ("3", "الملخص التنفيذي ودليل القراءة", "Executive Summary & Report Guide"),
            ("4", "معلومات النظام والموقع المستهدف", "Target Asset & Open Ports"),
            ("5", "منهجية وأدوات الفحص المستخدمة", "Assessment Methodology & Tools"),
            ("6", "التقييم الأمني الإجمالي (من 100)", "Overall Security Score & Trend"),
            ("7", "الإحصائيات والرسوم البيانية", "Statistics & Visual Charts"),
            ("8", "تصنيف الثغرات حسب مستوى الخطورة", "Vulnerabilities by Severity"),
        ]
        if self.report_mode == 'detailed':
            items.append(("9–12", "التفاصيل الكاملة، الأدلة، الأثر الأمني، والتوصيات", "Detailed Findings, Evidence, Impact & Remediation"))
        items.extend([
            ("13", "خطة الإصلاح حسب الأولوية", "Prioritized Remediation Roadmap"),
            ("14", "الخاتمة والتقييم النهائي", "Conclusion & Final Sign-off"),
        ])

        rows = [[
            Paragraph(self._ar("القسم" if self.is_arabic else "Section"), self.cell_h),
            Paragraph(self._ar("#"), self.cell_h),
        ]] if self.is_arabic else [[
            Paragraph("#", self.cell_h),
            Paragraph("Section", self.cell_h),
        ]]
        for num, ar_t, en_t in items:
            if self.is_arabic:
                rows.append([Paragraph(self._ar(ar_t), self.cell), Paragraph(num, self.cell_c)])
            else:
                rows.append([Paragraph(num, self.cell_c), Paragraph(en_t, self.cell)])

        col_w = [15.4 * cm, 2.0 * cm] if self.is_arabic else [2.0 * cm, 15.4 * cm]
        t = Table(rows, colWidths=col_w, repeatRows=1)
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), NAVY),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [WHITE, LIGHT_BG]),
            ('GRID', (0, 0), (-1, -1), 0.4, BORDER),
            ('PADDING', (0, 0), (-1, -1), 5),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        elements.append(t)
        return [KeepTogether(elements)]

    # ── Section 3: Executive Summary ──────────────────────────────────────────

    def _build_executive_summary(self):
        elements = self._section_header(3, "الملخص التنفيذي", "Executive Summary")
        summary = ''
        try:
            score_obj = self.scan_job.security_score
            summary = score_obj.executive_summary_ar if self.is_arabic else score_obj.executive_summary_en
            if not summary:
                from apps.ai_engine.engine import AIEngine
                from apps.results.models import Vulnerability
                vulns = list(Vulnerability.objects.filter(scan_job=self.scan_job))
                summary, _ = AIEngine().get_executive_summary(self.scan_job, score_obj.score, vulns, self.language)
        except Exception:
            summary = (
                f"تقرير تقييم أمني للأصل الرقمي {self.scan_job.asset.name} ({self.scan_job.asset.target})."
                if self.is_arabic else f"Security assessment report for {self.scan_job.asset.name}."
            )

        elements.append(Paragraph(self._ar(summary), self.body))
        elements.append(Spacer(1, 0.2 * cm))

        guide = (
            "دليل قراءة التقرير: (حرج / عالٍ) يتطلب تدخلاً فورياً لاحتمال تسريب البيانات أو تعطيل الخدمة؛ "
            "(متوسط) يُعالج خلال أسبوع لتعزيز الحماية؛ (منخفض) تحسينات وقائية وتقليل كشف المعلومات. "
            "فئات درجة الأمان: 85–100 ممتاز | 70–84 جيد | 50–69 تحذير | أقل من 50 خطر حرج."
            if self.is_arabic else
            "Report Guide: Critical/High require urgent remediation; Medium within 7 days; Low covers preventive hardening. "
            "Score Bands: 85-100 Excellent | 70-84 Good | 50-69 Warning | <50 Critical Risk."
        )
        gt = Table([[Paragraph(self._ar(guide), self.cell)]], colWidths=[17.4 * cm])
        gt.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), LIGHT_BG),
            ('BOX', (0, 0), (-1, -1), 0.8, TEAL),
            ('PADDING', (0, 0), (-1, -1), 8),
        ]))
        elements.append(gt)
        return [KeepTogether(elements)]

    # ── Section 4: Target Info & Open Ports ───────────────────────────────────

    def _build_target_info(self):
        elements = self._section_header(4, "معلومات النظام أو الموقع المستهدف", "Target System Information")
        asset = self.scan_job.asset
        ver_status = ("متحقق منه ومصرّح به" if asset.is_verified else "قيد التحقق") if self.is_arabic else ("Verified & Authorized" if asset.is_verified else "Pending")

        pairs = [
            ("اسم المؤسسة", self.scan_job.organization.name) if self.is_arabic else ("Organization", self.scan_job.organization.name),
            ("اسم الأصل", asset.name) if self.is_arabic else ("Asset Name", asset.name),
            ("العنوان المستهدف", asset.target) if self.is_arabic else ("Target URL / Host", asset.target),
            ("نوع الأصل وحالة التفويض", f"{asset.get_asset_type_display()} — {ver_status}") if self.is_arabic else ("Asset Type & Auth", f"{asset.get_asset_type_display()} — {ver_status}"),
        ]
        rows = []
        for k, v in pairs:
            if self.is_arabic:
                rows.append([Paragraph(self._ar(str(v)), self.cell), Paragraph(f"<b>{self._ar(k)}</b>", self.cell)])
            else:
                rows.append([Paragraph(f"<b>{k}</b>", self.cell), Paragraph(str(v), self.cell)])
        col_w = [12.4 * cm, 5.0 * cm] if self.is_arabic else [5.0 * cm, 12.4 * cm]
        t = Table(rows, colWidths=col_w)
        t.setStyle(TableStyle([
            ('ROWBACKGROUNDS', (0, 0), (-1, -1), [WHITE, LIGHT_BG]),
            ('GRID', (0, 0), (-1, -1), 0.4, BORDER),
            ('PADDING', (0, 0), (-1, -1), 6),
        ]))
        elements.append(t)

        # Open ports discovered from real RawScanResult (if any)
        open_ports = []
        for raw in self.scan_job.raw_results.filter(tool='nmap'):
            open_ports.extend(raw.parsed_data.get('open_ports', []))
        if open_ports:
            elements.append(Spacer(1, 0.25 * cm))
            elements.append(Paragraph(self._ar("المنافذ والخدمات المكتشفة فعلياً:" if self.is_arabic else "Discovered Open Ports & Services:"), self.h3))
            p_hdr = [Paragraph(self._ar(x), self.cell_h) for x in (["الإصدار", "الخدمة", "البروتوكول", "المنفذ"] if self.is_arabic else ["Port", "Protocol", "Service", "Version"])]
            p_rows = [p_hdr]
            for pd in open_ports[:15]:
                svc = pd.get('service', {}) or {}
                ver = f"{svc.get('product', '')} {svc.get('version', '')}".strip() or '—'
                vals = [ver, svc.get('name') or '—', pd.get('protocol', 'tcp').upper(), str(pd.get('port', '—'))]
                if not self.is_arabic:
                    vals = list(reversed(vals))
                p_rows.append([Paragraph(self._ar(v, max_chars=30), self.cell_c) for v in vals])
            pt = Table(p_rows, colWidths=[6.4 * cm, 4.4 * cm, 3.3 * cm, 3.3 * cm] if self.is_arabic else [3.3 * cm, 3.3 * cm, 4.4 * cm, 6.4 * cm], repeatRows=1)
            pt.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), NAVY_2),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [WHITE, LIGHT_BG]),
                ('GRID', (0, 0), (-1, -1), 0.4, BORDER),
                ('PADDING', (0, 0), (-1, -1), 4),
            ]))
            elements.append(pt)
        return elements

    # ── Section 5: Methodology & Tools ────────────────────────────────────────

    def _build_methodology(self):
        elements = self._section_header(5, "منهجية وأدوات الفحص المستخدمة", "Assessment Methodology & Tools")
        tools = [t for t, en in [('Nmap', self.scan_job.use_nmap), ('Nikto', self.scan_job.use_nikto)] if en] or ['Nmap']
        text = (
            f"اعتمد هذا التقييم على منهجية ShieldHub الدفاعية المصرّح بها باستخدام الأدوات الفعلية ({' + '.join(tools)}) "
            f"وفق المراحل التالية: (1) التحقق الإلزامي من ملكية وتفويض الأصل ومنع فحص الشبكات الداخلية (SSRF Guard)، "
            f"(2) اكتشاف المنافذ والخدمات وإعدادات خادم الويب، (3) توحيد المخرجات وإزالة التكرار وتصفية الإيجابيات الكاذبة، "
            f"(4) حساب التقييم الأمني من 100 وفق مبادئ CIA، (5) توليد التوصيات العلاجية عبر محرك الذكاء الاصطناعي (Gemini API مع البديل المحلي Offline Fallback). "
            f"تنويه مهني: لا يظهر في هذا التقرير أي ثغرة غير مرصودة فعلياً من أدوات الفحص."
            if self.is_arabic else
            f"This authorized assessment followed ShieldHub's defensive methodology using ({' + '.join(tools)}): "
            f"(1) Mandatory ownership verification & SSRF guard, (2) Port/service & web configuration discovery, "
            f"(3) Normalization, deduplication & false-positive filtering, (4) CIA-weighted Security Score (0–100), "
            f"and (5) Remediation guidance via Gemini AI with Offline Fallback. Only findings observed by scan tools are reported."
        )
        elements.append(Paragraph(self._ar(text), self.body))
        return elements

    # ── Section 6: Security Score & Comparison ────────────────────────────────

    def _build_score_section(self):
        elements = self._section_header(6, "التقييم الأمني الإجمالي (من 100)", "Overall Security Score (0–100)")
        score_obj = getattr(self.scan_job, 'security_score', None)
        if not score_obj:
            elements.append(Paragraph(self._ar("لم يُحسب التقييم بعد." if self.is_arabic else "Score not calculated."), self.body))
            return elements

        cat_map = {
            'excellent': ('ممتاز', SUCCESS),
            'good': ('جيد', TEAL),
            'warning': ('تحذير', WARNING),
            'critical': ('خطر حرج', DANGER),
        }
        cat_ar, cat_col = cat_map.get(score_obj.category, ('—', GRAY))
        cat_lbl = self._ar(cat_ar) if self.is_arabic else score_obj.category.upper()

        # 4 Severity KPI Badges + Score Card
        cards = [[
            Paragraph(f"<b>{score_obj.score:.1f} / 100</b>", ParagraphStyle('ScBig', fontSize=24, textColor=NAVY, fontName=self.font_bold, alignment=TA_CENTER)),
            Paragraph(f"<b>{cat_lbl}</b>", ParagraphStyle('ScCat', fontSize=15, textColor=cat_col, fontName=self.font_bold, alignment=TA_CENTER)),
        ]]
        st = Table(cards, colWidths=[8.7 * cm, 8.7 * cm])
        st.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), LIGHT_BG),
            ('BOX', (0, 0), (-1, -1), 1.2, cat_col),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, BORDER),
            ('PADDING', (0, 0), (-1, -1), 14),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        elements.append(st)

        # Previous scan comparison if available
        if score_obj.score_change is not None:
            elements.append(Spacer(1, 0.25 * cm))
            sign = '+' if score_obj.score_change >= 0 else ''
            cmp_txt = (
                f"المقارنة مع الفحص السابق: ارتفع/تغيّر التقييم من {score_obj.previous_score:.1f} إلى {score_obj.score:.1f} ({sign}{score_obj.score_change:.1f} نقطة)."
                if self.is_arabic else
                f"Comparison vs Previous Scan: {score_obj.previous_score:.1f} -> {score_obj.score:.1f} ({sign}{score_obj.score_change:.1f} pts)."
            )
            ct = Table([[Paragraph(self._ar(cmp_txt), self.cell)]], colWidths=[17.4 * cm])
            ct.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#ECFDF5') if score_obj.score_change >= 0 else colors.HexColor('#FEF2F2')),
                ('BOX', (0, 0), (-1, -1), 0.6, SUCCESS if score_obj.score_change >= 0 else DANGER),
                ('PADDING', (0, 0), (-1, -1), 7),
            ]))
            elements.append(ct)
        return [KeepTogether(elements)]

    # ── Section 7: Statistics & Native Vector Charts ──────────────────────────

    def _build_charts_section(self):
        from apps.results.models import Vulnerability
        elements = self._section_header(7, "الإحصائيات والرسوم البيانية", "Statistics & Visual Charts")

        vulns = Vulnerability.objects.filter(scan_job=self.scan_job).exclude(severity='info')
        counts = {
            'critical': vulns.filter(severity='critical').count(),
            'high': vulns.filter(severity='high').count(),
            'medium': vulns.filter(severity='medium').count(),
            'low': vulns.filter(severity='low').count(),
        }
        cia = {
            'C': vulns.filter(affects_confidentiality=True).count(),
            'I': vulns.filter(affects_integrity=True).count(),
            'A': vulns.filter(affects_availability=True).count(),
        }

        # Severity KPI row
        kpi_cells = []
        for sev, col in [('critical', DANGER), ('high', WARNING), ('medium', YELLOW), ('low', SUCCESS)]:
            lbl = self._ar(SEVERITY_LABELS_AR[sev]) if self.is_arabic else sev.upper()
            kpi_cells.append(Paragraph(
                f"<font size='16'><b>{counts[sev]}</b></font><br/><font size='8.5'>{lbl}</font>",
                ParagraphStyle(f'K_{sev}', textColor=WHITE, fontName=self.font_bold, alignment=TA_CENTER, leading=16),
            ))
        kt = Table([kpi_cells], colWidths=[4.35 * cm] * 4)
        kt.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, 0), DANGER),
            ('BACKGROUND', (1, 0), (1, 0), WARNING),
            ('BACKGROUND', (2, 0), (2, 0), YELLOW),
            ('BACKGROUND', (3, 0), (3, 0), SUCCESS),
            ('PADDING', (0, 0), (-1, -1), 9),
            ('GRID', (0, 0), (-1, -1), 1.5, WHITE),
        ]))
        elements.append(kt)
        elements.append(Spacer(1, 0.35 * cm))

        # Vector Bar Chart: Left = Severity Distribution, Right = CIA Triad Impact
        d = Drawing(17.4 * cm, 4.8 * cm)
        # Background frame
        d.add(Rect(0, 0, 17.4 * cm, 4.8 * cm, fillColor=LIGHT_BG, strokeColor=BORDER, strokeWidth=0.6))

        # Left chart title (Severity)
        sev_title = self._sl("توزيع الثغرات حسب الخطورة") if self.is_arabic else "Findings by Severity"
        d.add(String(4.3 * cm, 4.25 * cm, sev_title, fontName=self.font_bold, fontSize=9.5, fillColor=NAVY, textAnchor='middle'))
        max_sev = max(counts.values()) if any(counts.values()) else 1
        bar_items = [
            (self._sl('حرج') if self.is_arabic else 'Crit', counts['critical'], DANGER),
            (self._sl('عالٍ') if self.is_arabic else 'High', counts['high'], WARNING),
            (self._sl('متوسط') if self.is_arabic else 'Med', counts['medium'], YELLOW),
            (self._sl('منخفض') if self.is_arabic else 'Low', counts['low'], SUCCESS),
        ]
        y_pos = 3.35 * cm
        for lbl, val, col in bar_items:
            d.add(String(1.8 * cm, y_pos + 0.12 * cm, lbl, fontName=self.font_bold, fontSize=8.5, fillColor=DARK_TEXT, textAnchor='end'))
            bar_w = max(0.18 * cm, (val / max_sev) * 5.2 * cm) if val > 0 else 0.12 * cm
            d.add(Rect(2.1 * cm, y_pos, bar_w, 0.48 * cm, fillColor=col, strokeWidth=0))
            d.add(String(2.25 * cm + bar_w, y_pos + 0.12 * cm, str(val), fontName=self.font_bold, fontSize=8.5, fillColor=NAVY))
            y_pos -= 0.78 * cm

        # Divider
        d.add(Line(8.7 * cm, 0.4 * cm, 8.7 * cm, 4.4 * cm, strokeColor=BORDER, strokeWidth=0.7))

        # Right chart title (CIA Impact)
        cia_title = self._sl("الأثر على مبادئ CIA") if self.is_arabic else "CIA Triad Impact"
        d.add(String(13.0 * cm, 4.25 * cm, cia_title, fontName=self.font_bold, fontSize=9.5, fillColor=NAVY, textAnchor='middle'))
        max_cia = max(cia.values()) if any(cia.values()) else 1
        cia_items = [
            (self._sl('السرية C') if self.is_arabic else 'Conf (C)', cia['C'], TEAL),
            (self._sl('السلامة I') if self.is_arabic else 'Integ (I)', cia['I'], SKY),
            (self._sl('التوافر A') if self.is_arabic else 'Avail (A)', cia['A'], GREEN),
        ]
        y_pos = 3.15 * cm
        for lbl, val, col in cia_items:
            d.add(String(11.1 * cm, y_pos + 0.14 * cm, lbl, fontName=self.font_bold, fontSize=8.5, fillColor=DARK_TEXT, textAnchor='end'))
            bar_w = max(0.18 * cm, (val / max_cia) * 4.8 * cm) if val > 0 else 0.12 * cm
            d.add(Rect(11.35 * cm, y_pos, bar_w, 0.55 * cm, fillColor=col, strokeWidth=0))
            d.add(String(11.5 * cm + bar_w, y_pos + 0.14 * cm, str(val), fontName=self.font_bold, fontSize=8.5, fillColor=NAVY))
            y_pos -= 0.98 * cm

        elements.append(d)
        return [KeepTogether(elements)]

    # ── Section 8: Severity Classification Table ──────────────────────────────

    def _build_vulnerabilities_table(self):
        from apps.results.models import Vulnerability
        elements = self._section_header(8, "تصنيف الثغرات حسب مستوى الخطورة", "Vulnerabilities by Severity")

        vulns = Vulnerability.objects.filter(scan_job=self.scan_job).exclude(severity='info').order_by(
            models.Case(
                models.When(severity='critical', then=0),
                models.When(severity='high', then=1),
                models.When(severity='medium', then=2),
                models.When(severity='low', then=3),
                default=4, output_field=models.IntegerField(),
            )
        )
        if not vulns.exists():
            msg = "لم يتم رصد أي ثغرات أمنية في هذا الفحص." if self.is_arabic else "No security vulnerabilities were detected in this scan."
            elements.append(Paragraph(self._ar(msg), self.body))
            return elements

        hdrs = ['المصدر', 'المنفذ', 'الخطورة', 'عنوان الثغرة', '#'] if self.is_arabic else ['#', 'Vulnerability', 'Severity', 'Port', 'Source']
        rows = [[Paragraph(self._ar(h), self.cell_h) for h in hdrs]]

        for idx, v in enumerate(vulns, 1):
            v_title = (v.title_ar or v.title) if self.is_arabic else v.title
            sev_lbl = self._ar(SEVERITY_LABELS_AR.get(v.severity, v.severity)) if self.is_arabic else v.severity.upper()
            sev_col = SEVERITY_COLORS.get(v.severity, GRAY)
            sev_p = Paragraph(f"<b>{sev_lbl}</b>", ParagraphStyle('Sv', fontSize=8.5, textColor=sev_col, fontName=self.font_bold, alignment=TA_CENTER))
            if self.is_arabic:
                rows.append([
                    Paragraph(v.source.upper(), self.cell_c),
                    Paragraph(str(v.affected_port or '—'), self.cell_c),
                    sev_p,
                    Paragraph(self._ar(v_title[:90], max_chars=44), self.cell),
                    Paragraph(str(idx), self.cell_c),
                ])
            else:
                rows.append([
                    Paragraph(str(idx), self.cell_c),
                    Paragraph(v_title[:90], self.cell),
                    sev_p,
                    Paragraph(str(v.affected_port or '—'), self.cell_c),
                    Paragraph(v.source.upper(), self.cell_c),
                ])

        col_w = [2.2 * cm, 1.9 * cm, 2.3 * cm, 9.8 * cm, 1.2 * cm] if self.is_arabic else [1.2 * cm, 9.8 * cm, 2.3 * cm, 1.9 * cm, 2.2 * cm]
        t = Table(rows, colWidths=col_w, repeatRows=1)
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), NAVY),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [WHITE, LIGHT_BG]),
            ('GRID', (0, 0), (-1, -1), 0.4, BORDER),
            ('PADDING', (0, 0), (-1, -1), 5),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        elements.append(t)
        if vulns.count() <= 12:
            return [KeepTogether(elements)]
        return elements

    # ── Sections 9–12: Detailed Findings, Evidence, Impact & Remediation ──────

    def _build_detailed_vulnerability_cards(self):
        from apps.results.models import Vulnerability
        elements = [PageBreak()]
        elements.extend(self._section_header(
            9, "التفاصيل الكاملة للثغرات والأدلة والأثر الأمني والتوصيات (الأقسام 9–12)",
            "Detailed Findings, Evidence, Impact & Remediation (Sections 9–12)"
        ))

        vulns = Vulnerability.objects.filter(scan_job=self.scan_job).exclude(severity='info').order_by('ai_priority')[:50]
        if not vulns.exists():
            elements.append(Paragraph(self._ar("لا توجد ثغرات تتطلب تفصيلاً إضافياً." if self.is_arabic else "No detailed findings to display."), self.body))
            return elements

        for idx, v in enumerate(vulns, 1):
            sev_col = SEVERITY_COLORS.get(v.severity, GRAY)
            v_title = (v.title_ar or v.title) if self.is_arabic else v.title
            sev_lbl = self._ar(SEVERITY_LABELS_AR.get(v.severity, v.severity)) if self.is_arabic else v.severity.upper()
            desc = (v.description_ar or v.description) if self.is_arabic else (v.description or v.description_ar)
            impact = v.impact_summary_ar if self.is_arabic else v.impact_summary_en
            rec = v.ai_recommendation_ar if self.is_arabic else v.ai_recommendation
            evidence = f"Tool: {v.source.upper()} | Port: {v.affected_port or 'N/A'} | Service: {v.affected_service or 'N/A'} | CVE: {v.cve_id or 'N/A'}"

            parts = []
            if desc:
                parts.append(f"<b>{self._ar('9. وصف الثغرة:' if self.is_arabic else '9. Description:')}</b><br/>{self._ar(desc[:380])}")
            parts.append(f"<b>{self._ar('10. الدليل الفني المكتشف:' if self.is_arabic else '10. Technical Evidence:')}</b><br/>{xml_escape(evidence)}")
            parts.append(f"<b>{self._ar('11. الضرر والأثر الأمني (ماذا تسبب؟):' if self.is_arabic else '11. Security Impact:')}</b><br/>{self._ar(impact)}")
            if rec:
                parts.append(f"<b>{self._ar('12. التوصية وطريقة المعالجة:' if self.is_arabic else '12. Remediation Steps:')}</b><br/>{self._ar(rec[:650])}")

            card_title = f"#{idx} — {v_title[:95]}"
            card_data = [
                [
                    Paragraph(f"<b>{self._ar(card_title, max_chars=58)}</b>", ParagraphStyle(
                        'CT', fontSize=9.8, textColor=WHITE, fontName=self.font_bold, alignment=TA_RIGHT if self.is_arabic else TA_LEFT
                    )),
                    Paragraph(f"<b>{sev_lbl}</b>", ParagraphStyle('CS', fontSize=9, textColor=WHITE, fontName=self.font_bold, alignment=TA_CENTER)),
                ],
                [Paragraph("<br/><br/>".join(parts), self.body), ''],
            ]
            ct = Table(card_data, colWidths=[14.6 * cm, 2.8 * cm])
            ct.setStyle(TableStyle([
                ('SPAN', (0, 1), (1, 1)),
                ('BACKGROUND', (0, 0), (0, 0), NAVY_2),
                ('BACKGROUND', (1, 0), (1, 0), sev_col),
                ('BACKGROUND', (0, 1), (1, 1), WHITE),
                ('BOX', (0, 0), (-1, -1), 0.7, BORDER),
                ('LINEBELOW', (0, 0), (-1, 0), 1.4, sev_col),
                ('PADDING', (0, 0), (-1, -1), 7),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ]))
            elements.append(KeepTogether([ct, Spacer(1, 0.3 * cm)]))
        return elements

    # ── Section 13: Prioritized Remediation Action Plan ───────────────────────

    def _build_remediation_plan(self):
        from apps.results.models import Vulnerability
        elements = self._section_header(13, "خطة الإصلاح حسب الأولوية", "Prioritized Remediation Roadmap")
        vulns = Vulnerability.objects.filter(scan_job=self.scan_job).exclude(severity='info')
        p1 = vulns.filter(severity__in=['critical', 'high']).count()
        p2 = vulns.filter(severity='medium').count()
        p3 = vulns.filter(severity='low').count()

        plan_rows = [
            [
                Paragraph(self._ar("الإجراء المطلوب" if self.is_arabic else "Recommended Action"), self.cell_h),
                Paragraph(self._ar("العدد" if self.is_arabic else "Count"), self.cell_h),
                Paragraph(self._ar("الأولوية والإطار الزمني" if self.is_arabic else "Priority & Window"), self.cell_h),
            ] if self.is_arabic else [
                Paragraph("Priority & Window", self.cell_h),
                Paragraph("Count", self.cell_h),
                Paragraph("Recommended Action", self.cell_h),
            ]
        ]
        tiers = [
            ("فوري (24–48 ساعة) — حرج وعالٍ", str(p1), "إغلاق المنافذ الحساسة (مثل قواعد البيانات)، ترقيع الثغرات الحرجة، ثم إعادة الفحص فوراً.")
            if self.is_arabic else ("Immediate (24–48h) — Critical & High", str(p1), "Close exposed sensitive ports, patch critical/high issues, and re-scan immediately."),
            ("قصير المدى (7 أيام) — متوسط", str(p2), "تفعيل ترويسات الأمان (CSP/HSTS/X-Frame) وتحديث شهادات وإعدادات TLS.")
            if self.is_arabic else ("Short-Term (7 days) — Medium", str(p2), "Enable HTTP security headers (CSP/HSTS/X-Frame) and harden TLS configurations."),
            ("وقائي (30 يوماً) — منخفض", str(p3), "إخفاء إصدارات الخدمات في الترويسات وجدولة فحص أمني شهري دوري عبر ShieldHub.")
            if self.is_arabic else ("Preventive (30 days) — Low", str(p3), "Suppress service banners and schedule recurring monthly assessments via ShieldHub."),
        ]
        for tier, cnt, act in tiers:
            if self.is_arabic:
                plan_rows.append([Paragraph(self._ar(act, max_chars=52), self.cell), Paragraph(cnt, self.cell_c), Paragraph(f"<b>{self._ar(tier, max_chars=26)}</b>", self.cell)])
            else:
                plan_rows.append([Paragraph(f"<b>{tier}</b>", self.cell), Paragraph(cnt, self.cell_c), Paragraph(act, self.cell)])

        col_w = [10.4 * cm, 1.8 * cm, 5.2 * cm] if self.is_arabic else [5.2 * cm, 1.8 * cm, 10.4 * cm]
        t = Table(plan_rows, colWidths=col_w, repeatRows=1)
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), NAVY),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [WHITE, LIGHT_BG]),
            ('GRID', (0, 0), (-1, -1), 0.4, BORDER),
            ('PADDING', (0, 0), (-1, -1), 6),
        ]))
        elements.append(t)
        return [KeepTogether(elements)]

    # ── Section 14: Conclusion & Final Assessment ─────────────────────────────

    def _build_conclusion(self):
        elements = self._section_header(14, "الخاتمة والتقييم النهائي", "Conclusion & Final Assessment")
        score_obj = getattr(self.scan_job, 'security_score', None)
        sc = f"{score_obj.score:.1f}/100" if score_obj else "N/A"
        body = (
            f"يمثل هذا التقرير تقييماً أمنياً موثّقاً للحالة الخارجية للأصل ({self.scan_job.asset.target}) بدرجة أمان إجمالية ({sc}). "
            f"يوصى بتطبيق خطة الإصلاح حسب الأولوية ثم تنفيذ إعادة فحص عبر منصة ShieldHub للتحقق من إغلاق الثغرات وارتفاع مؤشر الأمان. "
            f"تنويه قانوني: أُعدّ هذا التقرير بموجب تفويض صريح من الجهة المعنية، وهو سري ومخصص للاستخدام الدفاعي المصرح به فقط."
            if self.is_arabic else
            f"This report documents the external security posture of ({self.scan_job.asset.target}) with an overall Security Score of ({sc}). "
            f"We recommend executing the prioritized remediation roadmap and running a follow-up ShieldHub scan to verify closure. "
            f"Legal Notice: Prepared under explicit authorization; confidential and strictly for defensive use."
        )
        elements.append(Paragraph(self._ar(body), self.body))
        return [KeepTogether(elements)]
