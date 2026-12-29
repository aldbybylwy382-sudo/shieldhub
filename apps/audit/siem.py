"""
ShieldHub — SOC / SIEM Log Formatting & Live File Emitter (JSONL / ECS & CEF)
Compatible with Wazuh, Splunk, Elastic (ELK / Filebeat), QRadar, ArcSight, and Microsoft Sentinel.
"""
import json
import os
from django.conf import settings


ACTION_META = {
    'login': ('authentication', 3),
    'logout': ('authentication', 2),
    'login_failed': ('authentication', 7),
    'create': ('configuration', 4),
    'update': ('configuration', 4),
    'delete': ('configuration', 6),
    'scan_start': ('vulnerability_scan', 5),
    'scan_cancel': ('vulnerability_scan', 4),
    'export': ('report_export', 4),
    'share': ('report_export', 5),
    'verify_asset': ('asset_management', 4),
    'admin_action': ('administration', 7),
}


def _cef_escape_header(val):
    return str(val or '').replace('\\', '\\\\').replace('|', '\\|').replace('\n', ' ').replace('\r', ' ')


def _cef_escape_ext(val):
    return (
        str(val or '')
        .replace('\\', '\\\\')
        .replace('=', '\\=')
        .replace('\n', ' ')
        .replace('\r', ' ')
    )


def format_siem_json(log):
    """Return an ECS/SIEM-compatible dictionary for Wazuh, Splunk, ELK, or Sentinel."""
    category, severity = ACTION_META.get(log.action, ('general', 3))
    return {
        '@timestamp': log.timestamp.isoformat(),
        'service': {
            'name': 'ShieldHub',
            'type': 'cybersecurity_assessment',
            'version': '2.0',
        },
        'event': {
            'id': str(log.id),
            'action': log.action,
            'category': category,
            'severity': severity,
            'outcome': 'failure' if log.action == 'login_failed' else 'success',
        },
        'user': {
            'email': log.user.email if log.user else 'system',
            'role': getattr(log.user, 'role', 'system') if log.user else 'system',
        },
        'organization': {
            'id': str(log.organization_id) if log.organization_id else None,
            'name': log.organization.name if log.organization else 'Platform',
        },
        'source': {
            'ip': log.ip_address or '',
        },
        'user_agent': {
            'original': (log.user_agent or '')[:250],
        },
        'shieldhub': {
            'target_model': log.target_model or '',
            'target_id': log.target_id or '',
        },
        'message': log.description or '',
    }


def format_cef(log):
    """Return a standard Common Event Format (CEF:0) line for Syslog / Splunk / QRadar / ArcSight."""
    _, severity = ACTION_META.get(log.action, ('general', 3))
    sig_id = _cef_escape_header(log.action)
    name = _cef_escape_header(log.get_action_display() if hasattr(log, 'get_action_display') else log.action)
    epoch_ms = int(log.timestamp.timestamp() * 1000)
    src = _cef_escape_ext(log.ip_address or '0.0.0.0')
    suser = _cef_escape_ext(log.user.email if log.user else 'system')
    org_name = _cef_escape_ext(log.organization.name if log.organization else 'Platform')
    msg = _cef_escape_ext((log.description or '')[:300])

    return (
        f"CEF:0|ShieldHub|SecurityPlatform|2.0|{sig_id}|{name}|{severity}|"
        f"rt={epoch_ms} src={src} suser={suser} cs1={org_name} cs1Label=Organization msg={msg}"
    )


def get_siem_log_path():
    """Return the path to the live SIEM JSONL log file (watched by Filebeat/Wazuh/Splunk)."""
    base_dir = getattr(settings, 'BASE_DIR', os.getcwd())
    log_dir = os.path.join(str(base_dir), 'logs')
    return os.path.join(log_dir, 'shieldhub_siem.jsonl')


def emit_siem_log(log):
    """Append a single-line JSON event to logs/shieldhub_siem.jsonl safely (never breaks requests)."""
    try:
        log_path = get_siem_log_path()
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        line = json.dumps(format_siem_json(log), ensure_ascii=False)
        with open(log_path, 'a', encoding='utf-8') as f:
            f.write(line + '\n')
    except Exception:
        pass
