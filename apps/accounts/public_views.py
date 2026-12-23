"""
ShieldHub — Public Commercial Landing Page, Legal Pages, Demo Requests & Support Tickets
Zero tenant/customer data is ever exposed to unauthenticated visitors.
"""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.translation import gettext_lazy as _
from apps.subscriptions.models import DemoRequest, Plan, SupportTicket


LEGAL_DOCS = {
    'terms': {
        'title': 'شروط الاستخدام — ShieldHub',
        'subtitle': 'الإطار القانوني والتشغيلي لاستخدام منصة ShieldHub السحابية',
        'sections': [
            ('1. القبول بالشروط', 'باستخدامك لمنصة ShieldHub أو إنشاء حساب عليها، فإنك توافق على الالتزام بجميع شروط الاستخدام وسياسات الأمان والخصوصية الموضحة هنا.'),
            ('2. التفويض القانوني ومسؤولية العميل', 'يتحمل العميل/المستخدم المسؤولية القانونية الكاملة عن امتلاك التفويض الصريح أو الملكية الفعلية لأي نطاق أو عنوان IP أو خادم يقوم بإضافته وفحصه عبر المنصة. وتحتفظ المنصة بحق إيقاف أي حساب يخالف ذلك.'),
            ('3. نطاق الخدمة المعتمد', 'تعمل ShieldHub في نطاق تقييم الثغرات وإدارة الأمن السيبراني (Vulnerability Assessment & Management) باستخدام Nmap وNikto دون تنفيذ استغلال هجومي أو معالجة تلقائية على خوادم العميل.'),
            ('4. حدود المسؤولية', 'تُقدَّم نتائج الفحص والتوصيات الاسترشادية لتحسين الوضع الأمني للمنشأة، ولا تُغني عن المراجعات البشرية المتخصصة أو الامتثال القانوني في بلد التشغيل.'),
        ],
    },
    'privacy': {
        'title': 'سياسة الخصوصية وحماية البيانات — ShieldHub',
        'subtitle': 'كيف نحمي بيانات منشأتك ونتائج فحوصاتك الأمنية',
        'sections': [
            ('1. عزل بيانات المؤسسات (Multi-Tenancy)', 'تُعزل بيانات كل منشأة (الأصول، الفحوصات، الثغرات، التقارير، وسجل العمليات) منطقياً وصلاحياً على مستوى الخادم وقاعدة البيانات بحيث لا يمكن لأي منشأة الوصول لبيانات منشأة أخرى.'),
            ('2. حماية البيانات الحساسة والذكاء الاصطناعي', 'تتم تنقية البيانات قبل إرسال أي وصف تقني لمحرك Gemini API لإزالة كلمات المرور والمفاتيح السرية، كما لا يتم تخزين أي بيانات بطاقات بنكية داخل ShieldHub.'),
            ('3. الاحتفاظ بالبيانات وحذف الحسابات', 'يحق لمدير المنشأة طلب تصدير تقاريره أو إغلاق حسابه وحذف بياناته وفق سياسة الاحتفاظ بالنسخ الاحتياطية الآمنة.'),
        ],
    },
    'acceptable-use': {
        'title': 'سياسة الاستخدام المقبول وإثبات الملكية',
        'subtitle': 'ضوابط الفحص الآمن وحماية البنية التحتية',
        'sections': [
            ('1. إلزامية إثبات الملكية قبل الفحص', 'لا يسمح النظام ببدء أي فحص أمني قبل اجتياز الأصل للتحقق المعتمد (سجل DNS TXT أو ملف التحقق أو التفويض الصريح).'),
            ('2. الأهداف المحظورة تلقائياً (حماية SSRF)', 'يُحظر تلقائياً فحص العناوين الداخلية (127.0.0.0/8، 10.0.0.0/8، 172.16.0.0/12، 192.168.0.0/16) وعناوين بيانات السحابة المحمية (169.254.169.254).'),
            ('3. الاستخدام غير المصرح به', 'يُمنع استخدام المنصة لإجراء هجمات حجب خدمة أو فحص مواقع حكومية أو خاصة دون إذن خطي صريح.'),
        ],
    },
    'subscriptions': {
        'title': 'سياسة الاشتراكات والإلغاء والدعم الفني',
        'subtitle': 'ضوابط الباقات والفوترة والتواصل التجاري',
        'sections': [
            ('1. الباقات وحدود الاستخدام', 'تُضبط حدود الأصول والفحوصات الشهرية وعمق الفحص من جهة الخادم وفق الباقة النشطة لكل منشأة. وتُحدد الأسعار التجارية النهائية رسمياً عند الإطلاق التجاري.'),
            ('2. التفعيل والتجديد والإلغاء', 'لا يُفعَّل أي اشتراك مدفوع إلا بعد تأكيد الدفع من الخادم (عبر بوابة دفع معتمدة أو تحويل بنكي موثق ومراجعة إدارية).'),
            ('3. الدعم الفني والتواصل', 'يمكن للمشتركين فتح تذاكر دعم فني مباشرة من داخل المنصة ومتابعة ردود الإدارة، كما يمكن للزوار إرسال استفساراتهم عبر نموذج التواصل.'),
        ],
    },
}


def landing_view(request):
    plans = Plan.objects.filter(is_active=True).order_by('display_order', 'price_monthly')
    return render(request, 'public/landing.html', {
        'plans': plans,
        'request_types': DemoRequest.RequestType.choices,
    })


def demo_request_view(request):
    if request.method == 'POST':
        full_name = request.POST.get('full_name', '').strip()
        email = request.POST.get('email', '').strip()
        org_name = request.POST.get('organization_name', '').strip()
        phone = request.POST.get('phone', '').strip()
        req_type = request.POST.get('request_type', DemoRequest.RequestType.DEMO)
        message_txt = request.POST.get('message', '').strip()

        if full_name and email:
            DemoRequest.objects.create(
                full_name=full_name,
                email=email,
                organization_name=org_name,
                phone=phone,
                request_type=req_type if req_type in dict(DemoRequest.RequestType.choices) else DemoRequest.RequestType.DEMO,
                message=message_txt,
            )
            messages.success(request, _('تم استلام طلبك بنجاح! سيتواصل معك فريق ShieldHub في أقرب وقت.'))
        else:
            messages.error(request, _('يرجى إدخال الاسم الكامل والبريد الإلكتروني على الأقل.'))
    return redirect('/#contact')


def legal_page_view(request, doc):
    info = LEGAL_DOCS.get(doc)
    if not info:
        raise Http404()
    return render(request, 'public/legal.html', {'doc': info, 'doc_slug': doc})


@login_required
def support_tickets_view(request):
    user = request.user
    if request.method == 'POST':
        action = request.POST.get('action', 'create')
        if action == 'reply' and user.is_platform_admin:
            tid = request.POST.get('ticket_id')
            ticket = get_object_or_404(SupportTicket, pk=tid)
            ticket.admin_reply = request.POST.get('admin_reply', '').strip()
            new_status = request.POST.get('status', SupportTicket.Status.RESOLVED)
            if new_status in dict(SupportTicket.Status.choices):
                ticket.status = new_status
            ticket.save(update_fields=['admin_reply', 'status', 'updated_at'])
            messages.success(request, _('تم حفظ رد الإدارة وتحديث حالة التذكرة.'))
            return redirect('support_tickets')
        else:
            subject = request.POST.get('subject', '').strip()
            desc = request.POST.get('description', '').strip()
            cat = request.POST.get('category', SupportTicket.Category.TECHNICAL)
            if subject and desc:
                SupportTicket.objects.create(
                    organization=user.organization,
                    created_by=user,
                    category=cat if cat in dict(SupportTicket.Category.choices) else SupportTicket.Category.TECHNICAL,
                    subject=subject,
                    description=desc,
                )
                messages.success(request, _('تم إرسال تذكرة الدعم الفني بنجاح.'))
            else:
                messages.error(request, _('يرجى تعبئة عنوان التذكرة ووصف المشكلة.'))
            return redirect('support_tickets')

    if user.is_platform_admin:
        tickets = SupportTicket.objects.select_related('created_by', 'organization').all()[:100]
        demo_requests = DemoRequest.objects.all()[:50]
    elif user.organization:
        tickets = SupportTicket.objects.filter(organization=user.organization).select_related('created_by')[:100]
        demo_requests = []
    else:
        tickets = SupportTicket.objects.filter(created_by=user)[:100]
        demo_requests = []

    return render(request, 'support/tickets.html', {
        'tickets': tickets,
        'demo_requests': demo_requests,
        'categories': SupportTicket.Category.choices,
        'statuses': SupportTicket.Status.choices,
    })
