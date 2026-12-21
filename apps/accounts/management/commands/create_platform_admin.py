import os
from datetime import timedelta
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone
from django.utils.crypto import get_random_string
from apps.accounts.models import User
from apps.organizations.models import Organization
from apps.subscriptions.models import Plan, Subscription


class Command(BaseCommand):
    help = 'Creates platform admin and optional demo organizations/accounts (dev only unless --force-demo)'

    def add_arguments(self, parser):
        parser.add_argument('--email', default=os.environ.get('SHIELDHUB_ADMIN_EMAIL', 'admin@shieldhub.local'))
        parser.add_argument('--password', default=os.environ.get('SHIELDHUB_ADMIN_PASSWORD', ''))
        parser.add_argument('--with-demo', action='store_true')
        parser.add_argument('--force-demo', action='store_true')
        parser.add_argument('--demo-password', default='')

    def handle(self, *args, **options):
        email = options['email']
        password = options['password']
        generated_admin_pwd = False

        if not password:
            if not settings.DEBUG:
                password = get_random_string(20)
                generated_admin_pwd = True
            else:
                password = get_random_string(16)
                generated_admin_pwd = True

        if not User.objects.filter(email=email).exists():
            User.objects.create_superuser(
                email=email,
                password=password,
                first_name='Platform',
                last_name='Admin',
            )
            self.stdout.write(self.style.SUCCESS(f"Created Platform Admin: {email}"))
            if generated_admin_pwd:
                self.stdout.write(self.style.WARNING(f"Generated one-time admin password: {password} (change immediately!)"))
        else:
            self.stdout.write(f"Platform Admin already exists: {email}")

        if options['with_demo']:
            if not settings.DEBUG and not options['force_demo']:
                raise CommandError("Refusing to seed demo accounts in production (DEBUG=False) without --force-demo.")

            demo_pwd = options['demo_password'] or get_random_string(16)
            pro_plan = Plan.objects.filter(name='Professional').first() or Plan.objects.first()
            demo_orgs = [
                ('شركة النخبة للتقنية', 'technology', 'admin@elite-tech.demo', 'member@elite-tech.demo'),
                ('مؤسسة الأفق التجارية', 'retail', 'admin@horizon-retail.demo', 'member@horizon-retail.demo'),
            ]
            for org_name, industry, admin_email, member_email in demo_orgs:
                org, _ = Organization.objects.get_or_create(
                    name=org_name,
                    defaults={'industry': industry, 'contact_email': admin_email}
                )
                if not User.objects.filter(email=admin_email).exists():
                    User.objects.create_user(
                        email=admin_email,
                        password=demo_pwd,
                        first_name='مدير',
                        last_name=org_name.split()[1],
                        role=User.Role.ORG_ADMIN,
                        organization=org,
                    )
                if not User.objects.filter(email=member_email).exists():
                    User.objects.create_user(
                        email=member_email,
                        password=demo_pwd,
                        first_name='موظف',
                        last_name=org_name.split()[1],
                        role=User.Role.ORG_MEMBER,
                        organization=org,
                    )
                if pro_plan and not org.active_subscription:
                    Subscription.objects.create(
                        organization=org,
                        plan=pro_plan,
                        status=Subscription.Status.ACTIVE,
                        expires_at=timezone.now() + timedelta(days=pro_plan.duration_days),
                    )
                self.stdout.write(self.style.SUCCESS(f"Seeded demo org: {org_name}"))
            if not options['demo_password']:
                self.stdout.write(self.style.WARNING(f"Generated demo password: {demo_pwd}"))
