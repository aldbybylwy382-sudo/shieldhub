# 🛡️ ShieldHub

**Cloud-Based Cybersecurity Assessment & Vulnerability Management Platform**

منصة سحابية احترافية لتقييم الأمن السيبراني وإدارة الثغرات الأمنية، مصممة للشركات الصغيرة والمتوسطة.

---

## 🚀 متطلبات التشغيل

| المتطلب | الإصدار المطلوب |
|---------|----------------|
| Python | 3.11+ |
| Django | 5.2 LTS |
| PostgreSQL | 14+ |
| Redis | 6+ |
| Nmap | 7.9+ |
| Nikto | 2.1+ |

---

## ⚙️ تثبيت بيئة التطوير

```bash
# 1. استنساخ المستودع
git clone https://github.com/yourusername/shieldhub.git
cd shieldhub

# 2. إنشاء البيئة الافتراضية
python -m venv venv
source venv/bin/activate  # Linux/Mac
# أو: .\venv\Scripts\Activate.ps1  # Windows

# 3. تثبيت الحزم
pip install -r requirements.txt

# 4. إعداد متغيرات البيئة
cp .env.example .env
# عدّل .env بالقيم الصحيحة

# 5. إنشاء قاعدة البيانات (PostgreSQL)
createdb shieldhub_db

# 6. تطبيق migrations
python manage.py migrate

# 7. إنشاء الباقات الافتراضية
python manage.py create_default_plans

# 8. إنشاء مستخدم مدير
python manage.py create_platform_admin

# 9. جمع الملفات الثابتة
python manage.py collectstatic

# 10. تشغيل الخادم
python manage.py runserver
```

## 🔧 تشغيل Celery Worker

```bash
# Terminal منفصل
celery -A config worker --loglevel=info

# Celery Beat (للمهام المجدولة)
celery -A config beat --loglevel=info
```

---

## 🏗️ هيكل المشروع

```
shieldhub/
├── config/              # إعدادات Django + Celery
├── apps/
│   ├── accounts/        # المستخدمون + المصادقة
│   ├── organizations/   # الشركات (Multi-Tenancy)
│   ├── assets/          # الأصول الرقمية
│   ├── scanner/         # محرك الفحص (Nmap + Nikto)
│   ├── results/         # معالجة النتائج + Security Score
│   ├── ai_engine/       # Gemini AI + Fallback Engine
│   ├── reports/         # توليد التقارير PDF/JSON
│   ├── subscriptions/   # نظام الباقات
│   └── audit/           # سجل العمليات
├── static/              # CSS + JS + Images
└── templates/           # قوالب HTML
```

---

## 🧪 تشغيل الاختبارات

```bash
python manage.py test tests.unit
python manage.py test tests.integration
python manage.py test  # جميع الاختبارات
```

---

## 📄 توثيق API

بعد تشغيل الخادم:
- Swagger UI: http://localhost:8000/api/docs/
- ReDoc: http://localhost:8000/api/redoc/

---

## 🔐 الأمان

- جميع الفحوصات تتطلب تحقق ملكية الأصل
- لا يتم فحص عناوين IP الداخلية أو المحمية
- يتم تسجيل جميع العمليات في Audit Log
- البيانات الحساسة لا تُرسل إلى خدمات خارجية

---

## 📜 الترخيص

MIT License — للأغراض الأكاديمية والتعليمية فقط
