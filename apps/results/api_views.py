"""
ShieldHub — Results API Serializers & ViewSets
"""
from rest_framework import serializers, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response
from apps.accounts.permissions import OrganizationQuerysetMixin, IsOrgMember
from .models import Vulnerability, SecurityScore


class VulnerabilitySerializer(serializers.ModelSerializer):
    cia_multiplier = serializers.FloatField(read_only=True)
    score_weight = serializers.IntegerField(read_only=True)
    score_contribution = serializers.FloatField(read_only=True)
    asset_name = serializers.CharField(source='scan_job.asset.name', read_only=True)

    class Meta:
        model = Vulnerability
        fields = [
            'id', 'scan_job', 'organization', 'asset_name',
            'title', 'title_ar', 'description', 'description_ar',
            'severity', 'source', 'cve_id', 'reference_url',
            'affects_confidentiality', 'affects_integrity', 'affects_availability',
            'cia_multiplier', 'score_weight', 'score_contribution',
            'affected_port', 'affected_protocol', 'affected_service', 'affected_path',
            'status', 'ai_explanation', 'ai_explanation_ar',
            'ai_recommendation', 'ai_recommendation_ar', 'ai_priority', 'ai_source',
            'created_at', 'updated_at',
        ]
        read_only_fields = [
            'id', 'scan_job', 'organization', 'title', 'title_ar',
            'description', 'description_ar', 'severity', 'source', 'cve_id',
            'affected_port', 'affected_protocol', 'affected_service', 'affected_path',
            'ai_explanation', 'ai_explanation_ar', 'ai_recommendation', 'ai_recommendation_ar',
            'ai_priority', 'ai_source', 'created_at', 'updated_at',
        ]


class SecurityScoreSerializer(serializers.ModelSerializer):
    asset_name = serializers.CharField(source='asset.name', read_only=True)
    asset_target = serializers.CharField(source='asset.target', read_only=True)

    class Meta:
        model = SecurityScore
        fields = [
            'id', 'scan_job', 'organization', 'asset', 'asset_name', 'asset_target',
            'score', 'category', 'critical_count', 'high_count', 'medium_count',
            'low_count', 'info_count', 'total_vulnerabilities', 'score_breakdown',
            'executive_summary_ar', 'executive_summary_en', 'ai_engine_used',
            'previous_score', 'score_change', 'calculated_at',
        ]


class VulnerabilityViewSet(OrganizationQuerysetMixin, viewsets.ModelViewSet):
    queryset = Vulnerability.objects.select_related('scan_job__asset', 'organization').all()
    serializer_class = VulnerabilitySerializer
    permission_classes = [IsOrgMember]
    http_method_names = ['get', 'patch', 'put', 'head', 'options']
    filterset_fields = ['severity', 'source', 'status', 'scan_job']
    search_fields = ['title', 'title_ar', 'cve_id', 'affected_service']


class SecurityScoreViewSet(OrganizationQuerysetMixin, viewsets.ReadOnlyModelViewSet):
    queryset = SecurityScore.objects.select_related('asset', 'scan_job').all()
    serializer_class = SecurityScoreSerializer
    permission_classes = [IsOrgMember]
    filterset_fields = ['asset', 'category']
