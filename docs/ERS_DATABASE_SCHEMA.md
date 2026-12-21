# ShieldHub — Database Schema & Entity-Relationship Specification (ERS)

## 1. مخطط الكيانات والعلاقات (ERD / ERS)

```mermaid
erDiagram
    ORGANIZATION ||--o{ USER : "employs"
    ORGANIZATION ||--o{ SUBSCRIPTION : "subscribes"
    PLAN ||--o{ SUBSCRIPTION : "defines"
    ORGANIZATION ||--o{ ASSET : "owns"
    USER ||--o{ ASSET : "registers/verifies"
    ORGANIZATION ||--o{ SCAN_JOB : "scopes"
    ASSET ||--o{ SCAN_JOB : "scanned_by"
    USER ||--o{ SCAN_JOB : "initiates"
    SCAN_JOB ||--o{ RAW_SCAN_RESULT : "produces"
    SCAN_JOB ||--o{ VULNERABILITY : "yields"
    SCAN_JOB ||--|| SECURITY_SCORE : "evaluated_by"
    ORGANIZATION ||--o{ REPORT : "owns"
    SCAN_JOB ||--o{ REPORT : "exported_as"
    USER ||--o{ REPORT : "generates"
    ORGANIZATION ||--o{ AUDIT_LOG : "records"
    USER ||--o{ AUDIT_LOG : "triggers"
```

## 2. وصف الكيانات والجداول (Tables Reference)

| الجدول (Table) | التطبيق (App) | الوصف والعلاقات |
|----------------|---------------|------------------|
| `organizations_organization` | `organizations` | بيانات الشركات/المستفيدين في بنية Multi-Tenancy (`id`, `name`, `slug`, `industry`, `is_active`). |
| `accounts_user` | `accounts` | المستخدمون وأدوارهم (`platform_admin`, `org_admin`, `org_member`) مرتبطون بـ `organization_id`. |
| `subscriptions_plan` | `subscriptions` | باقات الاشتراك (`max_assets`, `max_scans_monthly`, `max_users`, `scan_depth_allowed`, `duration_days`). |
| `subscriptions_subscription` | `subscriptions` | اشتراك كل شركة وعداد الاستهلاك الشهري (`scans_used_this_month`, `expires_at`, `status`). |
| `assets_asset` | `assets` | الأصول الرقمية المصرح بفحصها (`target`, `asset_type`, `verification_status`, `verification_token`, `latest_score`). |
| `scanner_scanjob` | `scanner` | مهام الفحص الخلفية عبر Celery (`scan_type`, `status`, `use_nmap`, `use_nikto`, `celery_task_id`, `started_at`, `completed_at`). |
| `scanner_rawscanresult` | `scanner` | المخرجات الخام غير المعدّلة من Nmap (XML) وNikto (JSON) لأغراض المراجعة والتدقيق. |
| `results_vulnerability` | `results` | الثغرات الموحّدة بعد التطبيع وإزالة التكرار (`fingerprint`, `severity`, `source`, `cve_id`, `CIA`, `ai_recommendation_ar/en`). |
| `results_securityscore` | `results` | نتيجة درجة الأمان (`score`, `category`, `score_breakdown`, `executive_summary_ar/en`, `previous_score`, `score_change`). |
| `reports_report` | `reports` | التقارير المصدرة (`pdf`, `json`, `language`, `share_token`, `is_shared`, `share_expires_at`). |
| `audit_auditlog` | `audit` | سجل العمليات الأمنية والإدارية (`action`, `user`, `organization`, `ip_address`, `timestamp`). |
