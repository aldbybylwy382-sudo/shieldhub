"""
ShieldHub — Accounts API Views
"""
from rest_framework import viewsets, generics, status, permissions
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.exceptions import PermissionDenied
from apps.audit.models import log_action, AuditLog
from .models import User
from .serializers import UserSerializer, RegisterSerializer, OrgMemberCreateSerializer
from .permissions import IsOrgAdmin, IsOrgMember


class RegisterAPIView(generics.CreateAPIView):
    permission_classes = [permissions.AllowAny]
    serializer_class = RegisterSerializer

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        log_action(
            user=user,
            action=AuditLog.Action.CREATE,
            description=f"API registration for organization: {user.organization.name}",
            organization=user.organization,
        )
        return Response(UserSerializer(user).data, status=status.HTTP_201_CREATED)


class MeAPIView(generics.RetrieveUpdateAPIView):
    permission_classes = [permissions.IsAuthenticated]
    serializer_class = UserSerializer

    def get_object(self):
        return self.request.user


class OrgMemberViewSet(viewsets.ModelViewSet):
    """Manage members within the current organization."""
    permission_classes = [IsOrgMember]

    def get_serializer_class(self):
        if self.action == 'create':
            return OrgMemberCreateSerializer
        return UserSerializer

    def get_queryset(self):
        if getattr(self, 'swagger_fake_view', False):
            return User.objects.none()
        user = self.request.user
        if not user.is_authenticated:
            return User.objects.none()
        if user.is_platform_admin:
            return User.objects.all()
        if not user.organization_id:
            return User.objects.none()
        return User.objects.filter(organization_id=user.organization_id)

    def get_permissions(self):
        if self.action in ['create', 'update', 'partial_update', 'destroy']:
            return [IsOrgAdmin()]
        return [IsOrgMember()]

    def perform_create(self, serializer):
        user = self.request.user
        org = user.organization
        if not org and not user.is_platform_admin:
            raise PermissionDenied("No organization associated with account.")

        # Enforce subscription max_users limit in backend
        sub = org.active_subscription if org else None
        if sub and sub.plan.max_users != -1:
            current_users = org.members.filter(is_active=True).count()
            if current_users >= sub.plan.max_users:
                raise PermissionDenied(
                    f"Subscription limit reached: max {sub.plan.max_users} users allowed on {sub.plan.name} plan."
                )

        new_member = User.objects.create_user(
            email=serializer.validated_data['email'],
            password=serializer.validated_data['password'],
            first_name=serializer.validated_data['first_name'],
            last_name=serializer.validated_data['last_name'],
            role=serializer.validated_data.get('role', User.Role.ORG_MEMBER),
            phone=serializer.validated_data.get('phone', ''),
            preferred_language=serializer.validated_data.get('preferred_language', 'ar'),
            organization=org,
        )
        serializer.instance = new_member
        log_action(
            user=user,
            action=AuditLog.Action.CREATE,
            description=f"Added member {new_member.email} ({new_member.role})",
            organization=org,
            target_model='User',
            target_id=new_member.id,
        )
