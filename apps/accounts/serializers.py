"""
ShieldHub — Accounts Serializers
"""
from datetime import timedelta
from django.utils import timezone
from rest_framework import serializers
from .models import User


class UserSerializer(serializers.ModelSerializer):
    organization_name = serializers.CharField(source='organization.name', read_only=True)
    full_name = serializers.CharField(source='get_full_name', read_only=True)

    class Meta:
        model = User
        fields = [
            'id', 'email', 'first_name', 'last_name', 'full_name',
            'role', 'organization', 'organization_name',
            'is_platform_admin', 'is_active', 'preferred_language',
            'phone', 'date_joined', 'last_login',
        ]
        read_only_fields = [
            'id', 'email', 'role', 'is_active',
            'organization', 'is_platform_admin', 'date_joined', 'last_login',
        ]


class RegisterSerializer(serializers.Serializer):
    email = serializers.EmailField()
    first_name = serializers.CharField(max_length=100)
    last_name = serializers.CharField(max_length=100)
    password = serializers.CharField(write_only=True, min_length=10)
    org_name = serializers.CharField(max_length=200)
    industry = serializers.CharField(max_length=30, default='other')

    def validate_email(self, value):
        if User.objects.filter(email=value.lower()).exists():
            raise serializers.ValidationError("This email is already registered.")
        return value.lower()

    def create(self, validated_data):
        from apps.organizations.models import Organization
        from apps.subscriptions.models import Plan, Subscription

        org = Organization.objects.create(
            name=validated_data['org_name'],
            industry=validated_data.get('industry', 'other'),
            contact_email=validated_data['email'],
        )
        user = User.objects.create_user(
            email=validated_data['email'],
            password=validated_data['password'],
            first_name=validated_data['first_name'],
            last_name=validated_data['last_name'],
            organization=org,
            role=User.Role.ORG_ADMIN,
        )
        free_plan = Plan.objects.filter(is_active=True).order_by('price_monthly').first()
        if free_plan:
            Subscription.objects.create(
                organization=org,
                plan=free_plan,
                status=Subscription.Status.TRIAL,
                expires_at=timezone.now() + timedelta(days=free_plan.duration_days),
            )
        return user


class OrgMemberCreateSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, min_length=10)

    class Meta:
        model = User
        fields = ['id', 'email', 'first_name', 'last_name', 'role', 'password', 'phone', 'preferred_language']
        read_only_fields = ['id']

    def validate_role(self, value):
        if value == User.Role.PLATFORM_ADMIN:
            raise serializers.ValidationError("Cannot assign platform_admin role via organization member endpoint.")
        return value

    def validate_email(self, value):
        if User.objects.filter(email=value.lower()).exists():
            raise serializers.ValidationError("This email is already registered.")
        return value.lower()
