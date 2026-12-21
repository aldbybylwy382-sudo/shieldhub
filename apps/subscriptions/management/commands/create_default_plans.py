from django.core.management.base import BaseCommand
from apps.subscriptions.models import Plan


class Command(BaseCommand):
    help = 'Creates default ShieldHub subscription plans (Free, Starter, Professional, Enterprise)'

    def handle(self, *args, **options):
        defaults = [
            {
                'name': 'Free',
                'name_ar': 'مجانية',
                'description': 'Basic assessment for small sites',
                'description_ar': 'تقييم أساسي للمواقع الصغيرة',
                'max_assets': 2,
                'max_scans_monthly': 5,
                'max_users': 2,
                'scan_depth_allowed': Plan.ScanDepth.QUICK,
                'duration_days': 30,
                'price_monthly': 0,
                'price_yearly': 0,
                'display_order': 1,
            },
            {
                'name': 'Starter',
                'name_ar': 'البداية',
                'description': 'For growing businesses needing standard web & port checks',
                'description_ar': 'للشركات الناشئة التي تحتاج فحص المنافذ وخوادم الويب',
                'max_assets': 10,
                'max_scans_monthly': 30,
                'max_users': 5,
                'scan_depth_allowed': Plan.ScanDepth.STANDARD,
                'duration_days': 365,
                'price_monthly': 29,
                'price_yearly': 290,
                'display_order': 2,
            },
            {
                'name': 'Professional',
                'name_ar': 'الاحترافية',
                'description': 'Full vulnerability scanning & AI advisory for SMEs',
                'description_ar': 'فحص شامل للثغرات وتوصيات ذكية للشركات الصغيرة والمتوسطة',
                'max_assets': 50,
                'max_scans_monthly': 100,
                'max_users': 20,
                'scan_depth_allowed': Plan.ScanDepth.ALL,
                'duration_days': 365,
                'price_monthly': 79,
                'price_yearly': 790,
                'is_featured': True,
                'display_order': 3,
            },
            {
                'name': 'Enterprise',
                'name_ar': 'المؤسسات',
                'description': 'Unlimited assets, scans, and dedicated support',
                'description_ar': 'أصول وفحوصات غير محدودة ودعم مخصص للمؤسسات',
                'max_assets': -1,
                'max_scans_monthly': -1,
                'max_users': -1,
                'scan_depth_allowed': Plan.ScanDepth.ALL,
                'duration_days': 365,
                'price_monthly': 199,
                'price_yearly': 1990,
                'display_order': 4,
            },
        ]

        for p_data in defaults:
            plan, created = Plan.objects.update_or_create(
                name=p_data['name'],
                defaults=p_data,
            )
            action = 'Created' if created else 'Updated'
            self.stdout.write(self.style.SUCCESS(f"{action} plan: {plan.name}"))
