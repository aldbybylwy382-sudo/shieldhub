"""
ShieldHub — Scanner Engine
Integrates Nmap and Nikto with strict security & ownership validation
"""
import subprocess
import tempfile
import os
import json
import logging
import ipaddress
import re
import socket
import xml.etree.ElementTree as ET
from urllib.parse import urlparse
from typing import Optional
from django.conf import settings

logger = logging.getLogger(__name__)


# ── Security Validation ───────────────────────────────────────────────────────

BLOCKED_NETWORKS = [
    ipaddress.ip_network(net) for net in getattr(settings, 'SCANNER_BLOCKED_NETWORKS', [
        '10.0.0.0/8',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '127.0.0.0/8',
        '169.254.0.0/16',
        '::1/128',
        'fc00::/7',
    ])
]

BLOCKED_HOSTNAMES = {
    'localhost',
    'localhost.localdomain',
    'broadcasthost',
    'metadata.google.internal',
    'metadata',
}


def extract_host(target: str) -> str:
    """Extract clean hostname or IP from URL/domain/IP string."""
    t = target.strip()
    if '://' in t:
        parsed = urlparse(t)
        host = parsed.hostname or ''
    else:
        host = t.split('/')[0].split(':')[0]
    return host.strip().lower()


def _is_ip_blocked(ip_obj) -> tuple[bool, str]:
    for net in BLOCKED_NETWORKS:
        if ip_obj.version == net.version and ip_obj in net:
            return True, f"Target IP '{ip_obj}' is in blocked/reserved network {net}"
    if ip_obj.is_private:
        return True, f"Target IP '{ip_obj}' is a private address"
    if ip_obj.is_loopback:
        return True, f"Target IP '{ip_obj}' is a loopback address"
    if ip_obj.is_link_local:
        return True, f"Target IP '{ip_obj}' is a link-local/cloud metadata address"
    if ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
        return True, f"Target IP '{ip_obj}' is a reserved/unspecified address"
    return False, "OK"


def is_target_safe(target: str, resolve_dns: bool = False) -> tuple[bool, str]:
    """
    Validate that target is safe to scan.
    Blocks internal IPs, loopback, cloud metadata (169.254.169.254), and reserved ranges.
    Returns (is_safe, reason).
    """
    raw = target.strip()
    if not raw:
        return False, "Target cannot be empty"

    # Handle CIDR ranges safely
    if '/' in raw and '://' not in raw:
        try:
            net = ipaddress.ip_network(raw, strict=False)
            if net.num_addresses > 256:
                return False, "CIDR range too large (max /24 = 256 hosts)"
            blocked, reason = _is_ip_blocked(net.network_address)
            if blocked:
                return False, reason
            for blocked_net in BLOCKED_NETWORKS:
                if net.version == blocked_net.version and net.overlaps(blocked_net):
                    return False, f"CIDR '{raw}' overlaps blocked network {blocked_net}"
            return True, "OK"
        except ValueError:
            pass

    host = extract_host(raw)
    if not host:
        return False, f"Invalid target format: '{target}'"

    if host in BLOCKED_HOSTNAMES or host.endswith('.local') or host.endswith('.internal'):
        return False, f"Target '{host}' is a blocked internal hostname"

    # Try parsing as IP
    try:
        ip = ipaddress.ip_address(host)
        blocked, reason = _is_ip_blocked(ip)
        return (not blocked), reason
    except ValueError:
        pass

    # Basic hostname character validation to avoid command injection
    if not re.match(r'^[a-z0-9]([a-z0-9\-\.]*[a-z0-9])?$', host):
        return False, f"Target '{host}' contains invalid characters"

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                resolved_ip = ipaddress.ip_address(info[4][0])
                blocked, reason = _is_ip_blocked(resolved_ip)
                if blocked:
                    return False, f"Domain '{host}' resolves to blocked IP: {reason}"
        except socket.gaierror:
            pass  # DNS resolution may fail offline or during unit tests

    return True, "OK"


# ── Scan Configuration ────────────────────────────────────────────────────────

SCAN_PROFILES = {
    'quick': {
        'name': 'Quick Scan',
        'name_ar': 'فحص سريع',
        'tools': ['Nmap'],
        'use_nmap': True,
        'use_nikto': False,
        'nmap_flags': ['-sV', '--top-ports', '100', '-T4', '--open'],
        'nikto_flags': ['-Tuning', '1', '-timeout', '15', '-maxtime', '120s'],
        'description': 'Fast discovery of top 100 ports and active service versions using Nmap.',
        'description_ar': 'اكتشاف سريع لأهم 100 منفذ وإصدارات الخدمات النشطة باستخدام Nmap.',
        'estimated_time_ar': '2 - 5 دقائق',
        'estimated_time_en': '2 - 5 minutes',
    },
    'standard': {
        'name': 'Standard Scan',
        'name_ar': 'فحص قياسي',
        'tools': ['Nmap', 'Nikto'],
        'use_nmap': True,
        'use_nikto': True,
        'nmap_flags': ['-sV', '-sC', '--top-ports', '1000', '-T3', '--open'],
        'nikto_flags': ['-Tuning', '123', '-timeout', '30', '-maxtime', '300s'],
        'description': 'Top 1000 ports + NSE default scripts (Nmap) + web server misconfiguration checks (Nikto).',
        'description_ar': 'فحص أهم 1000 منفذ مع سكريبتات NSE الافتراضية (Nmap) وفحص إعدادات خادم الويب (Nikto).',
        'estimated_time_ar': '5 - 15 دقيقة',
        'estimated_time_en': '5 - 15 minutes',
    },
    'comprehensive': {
        'name': 'Comprehensive Scan',
        'name_ar': 'فحص شامل',
        'tools': ['Nmap', 'Nikto'],
        'use_nmap': True,
        'use_nikto': True,
        'nmap_flags': ['-sV', '-sC', '--script', 'vuln', '-p-', '-T3', '--open'],
        'nikto_flags': ['-Tuning', '1234567890abcde', '-timeout', '60', '-maxtime', '900s'],
        'description': 'Full port range (1-65535), vulnerability NSE scripts (Nmap), and exhaustive web checks (Nikto).',
        'description_ar': 'فحص جميع المنافذ (65535) وسكريبتات اكتشاف الثغرات (Nmap) وفحص خادم الويب الشامل (Nikto).',
        'estimated_time_ar': '15 - 60 دقيقة',
        'estimated_time_en': '15 - 60 minutes',
    },
}


# ── Nmap Scanner ──────────────────────────────────────────────────────────────

class NmapScanner:
    def __init__(self):
        self.nmap_path = getattr(settings, 'NMAP_PATH', 'nmap')

    def scan(self, target: str, scan_type: str = 'quick',
             timeout: Optional[int] = None) -> dict:
        """Run Nmap scan and return raw XML + parsed structured data."""
        is_safe, reason = is_target_safe(target, resolve_dns=True)
        if not is_safe:
            raise SecurityError(reason)

        host = extract_host(target)
        profile = SCAN_PROFILES.get(scan_type, SCAN_PROFILES['quick'])
        timeout = timeout or settings.SCAN_TIMEOUT.get(scan_type, 300)

        extra_os_flags = ['--unprivileged', '-Pn'] if os.name == 'nt' else []
        cmd = [
            self.nmap_path,
            '-oX', '-',
            '--stats-every', '30s',
        ] + extra_os_flags + profile['nmap_flags'] + [host]

        logger.info(f"Starting Nmap: {' '.join(cmd)}")

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            if result.returncode not in [0, 1]:
                raise ScanError(f"Nmap failed (code {result.returncode}): {result.stderr}")

            raw_xml = result.stdout
            parsed = self._parse_xml(raw_xml)
            parsed['raw_command'] = ' '.join(cmd)
            return {'raw': raw_xml, 'parsed': parsed}

        except subprocess.TimeoutExpired:
            raise ScanError(f"Nmap scan timed out after {timeout}s")
        except FileNotFoundError:
            raise ScanError(f"Nmap executable not found at '{self.nmap_path}'. Please install Nmap on the server.")

    def _parse_xml(self, xml_text: str) -> dict:
        """Parse Nmap XML output into structured data."""
        result = {
            'hosts': [],
            'open_ports': [],
            'services': [],
            'vulnerabilities': [],
            'scan_stats': {},
        }

        if not xml_text or not xml_text.strip():
            return result

        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as e:
            logger.error(f"Nmap XML parse error: {e}")
            return result

        runstats = root.find('runstats')
        if runstats is not None:
            finished = runstats.find('finished')
            if finished is not None:
                result['scan_stats'] = {
                    'elapsed': finished.get('elapsed'),
                    'summary': finished.get('summary'),
                }

        for host in root.findall('host'):
            host_data = self._parse_host(host)
            if host_data:
                result['hosts'].append(host_data)
                result['open_ports'].extend(host_data.get('open_ports', []))
                result['services'].extend(host_data.get('services', []))
                result['vulnerabilities'].extend(
                    self._extract_vulns_from_host(host_data)
                )

        return result

    def _parse_host(self, host_elem) -> Optional[dict]:
        status = host_elem.find('status')
        if status is not None and status.get('state') != 'up':
            return None

        addr = host_elem.find('address')
        ip = addr.get('addr', '') if addr is not None else ''

        hostname = ''
        hostnames = host_elem.find('hostnames')
        if hostnames is not None:
            hn = hostnames.find('hostname')
            if hn is not None:
                hostname = hn.get('name', '')

        open_ports = []
        services = []

        ports = host_elem.find('ports')
        if ports is not None:
            for port in ports.findall('port'):
                state = port.find('state')
                if state is None or state.get('state') != 'open':
                    continue

                portid = int(port.get('portid', 0))
                protocol = port.get('protocol', 'tcp')

                service_elem = port.find('service')
                service_info = {}
                if service_elem is not None:
                    service_info = {
                        'name': service_elem.get('name', ''),
                        'product': service_elem.get('product', ''),
                        'version': service_elem.get('version', ''),
                        'extrainfo': service_elem.get('extrainfo', ''),
                        'tunnel': service_elem.get('tunnel', ''),
                    }

                scripts = {}
                for script in port.findall('script'):
                    scripts[script.get('id', '')] = script.get('output', '')

                port_data = {
                    'port': portid,
                    'protocol': protocol,
                    'state': 'open',
                    'service': service_info,
                    'scripts': scripts,
                }
                open_ports.append(port_data)

                if service_info.get('name'):
                    services.append({
                        'port': portid,
                        'protocol': protocol,
                        'service': service_info.get('name'),
                        'product': service_info.get('product'),
                        'version': service_info.get('version'),
                    })

        os_info = {}
        os_elem = host_elem.find('os')
        if os_elem is not None:
            osmatch = os_elem.find('osmatch')
            if osmatch is not None:
                os_info = {
                    'name': osmatch.get('name'),
                    'accuracy': osmatch.get('accuracy'),
                }

        return {
            'ip': ip,
            'hostname': hostname,
            'open_ports': open_ports,
            'services': services,
            'os': os_info,
        }

    def _extract_vulns_from_host(self, host_data: dict) -> list:
        """Extract potential security findings from Nmap port/service/NSE results."""
        vulns = []

        for port_data in host_data.get('open_ports', []):
            port = port_data['port']
            protocol = port_data.get('protocol', 'tcp')
            service = port_data.get('service', {})
            scripts = port_data.get('scripts', {})

            version = service.get('version', '')
            product = service.get('product', '')
            service_name = service.get('name', '') or service.get('service', '')

            # Unencrypted remote management / Telnet
            if service_name == 'telnet' or port == 23:
                vulns.append({
                    'title': f'Unencrypted Telnet Service Exposed on Port {port}',
                    'title_ar': f'خدمة Telnet غير مشفرة مكشوفة على المنفذ {port}',
                    'severity': 'critical',
                    'source': 'nmap',
                    'port': port,
                    'protocol': protocol,
                    'service': service_name or 'telnet',
                    'description': 'Telnet transmits credentials and session data in plaintext over the network.',
                    'description_ar': 'ينقل بروتوكول Telnet بيانات الدخول والجلسة كنص واضح غير مشفر عبر الشبكة.',
                    'affects_confidentiality': True,
                    'affects_integrity': True,
                    'affects_availability': False,
                    'cve': '',
                })

            # Unencrypted FTP
            if service_name == 'ftp' and port == 21:
                vulns.append({
                    'title': f'Unencrypted FTP Service Exposed on Port {port}',
                    'title_ar': f'خدمة FTP غير مشفرة مكشوفة على المنفذ {port}',
                    'severity': 'medium',
                    'source': 'nmap',
                    'port': port,
                    'protocol': protocol,
                    'service': service_name,
                    'description': 'FTP transmits usernames, passwords, and files in plaintext.',
                    'description_ar': 'ينقل بروتوكول FTP بيانات الدخول والملفات دون تشفير.',
                    'affects_confidentiality': True,
                    'affects_integrity': False,
                    'affects_availability': False,
                    'cve': '',
                })

            # Exposed remote management ports (RDP / VNC / SMB)
            if port in [3389, 5900, 445] and service_name in ['ms-wbt-server', 'vnc', 'microsoft-ds', '']:
                vulns.append({
                    'title': f'Exposed Remote Management / File Sharing Port {port} ({service_name or "remote"})',
                    'title_ar': f'منفذ إدارة عن بُعد / مشاركة ملفات مفتوح ({port})',
                    'severity': 'high',
                    'source': 'nmap',
                    'port': port,
                    'protocol': protocol,
                    'service': service_name or f'port-{port}',
                    'description': f'Port {port} is publicly reachable, increasing exposure to brute-force and remote exploits.',
                    'description_ar': f'المنفذ {port} متاح للوصول العام، مما يزيد خطر هجمات التخمين والاستغلال عن بُعد.',
                    'affects_confidentiality': True,
                    'affects_integrity': True,
                    'affects_availability': False,
                    'cve': '',
                })

            # Exposed database ports
            if port in [3306, 5432, 27017, 6379, 1433]:
                vulns.append({
                    'title': f'Publicly Accessible Database Service on Port {port} ({service_name or "db"})',
                    'title_ar': f'خدمة قاعدة بيانات متاحة للعامة على المنفذ {port}',
                    'severity': 'high',
                    'source': 'nmap',
                    'port': port,
                    'protocol': protocol,
                    'service': service_name or 'database',
                    'description': f'Database port {port} should not be exposed directly to the public internet.',
                    'description_ar': f'يجب عدم إتاحة منفذ قاعدة البيانات ({port}) مباشرة عبر الإنترنت العام.',
                    'affects_confidentiality': True,
                    'affects_integrity': True,
                    'affects_availability': True,
                    'cve': '',
                })

            # Version disclosure
            if product and version:
                vulns.append({
                    'title': f'Service Version Disclosure: {product} {version} on Port {port}',
                    'title_ar': f'كشف إصدار الخدمة: {product} {version} على المنفذ {port}',
                    'severity': 'low',
                    'source': 'nmap',
                    'port': port,
                    'protocol': protocol,
                    'service': service_name,
                    'description': f'The service banner exposes detailed software version ({product} {version}).',
                    'description_ar': f'تكشف الخدمة عن اسم البرنامج ورقم الإصدار ({product} {version}) مما يسهل استهداف الثغرات المعروفة.',
                    'affects_confidentiality': True,
                    'affects_integrity': False,
                    'affects_availability': False,
                    'cve': '',
                })

            # NSE vuln/ssl scripts output (filter out informational-only scripts to reduce False Positives)
            INFO_ONLY_NSE_SCRIPTS = {
                'ssl-cert', 'ssl-date', 'http-title', 'http-server-header',
                'clock-skew', 'ssh-hostkey', 'smtp-commands', 'fingerprint-strings',
            }
            for script_id, output in scripts.items():
                if not output:
                    continue
                lower_id = script_id.lower()
                if 'vuln' in lower_id or 'ssl' in lower_id or 'cve' in output.upper():
                    upper_out = output.upper()
                    if lower_id in INFO_ONLY_NSE_SCRIPTS and 'VULNERABLE' not in upper_out and 'EXPIRED' not in upper_out:
                        severity = 'info'
                    else:
                        severity = 'medium'
                        if 'VULNERABLE' in upper_out or 'HIGH' in upper_out:
                            severity = 'high'
                        if any(k in upper_out for k in ['CRITICAL', 'CVE-2017-0144', 'ETERNALBLUE', 'HEARTBLEED', 'LOG4J']):
                            severity = 'critical'

                    cve = ''
                    cve_match = re.search(r'CVE-\d{4}-\d+', output, re.IGNORECASE)
                    if cve_match:
                        cve = cve_match.group().upper()

                    vulns.append({
                        'title': f'NSE Finding ({script_id}) on Port {port}',
                        'title_ar': f'نتيجة فحص NSE ({script_id}) على المنفذ {port}',
                        'severity': severity,
                        'source': 'nmap',
                        'port': port,
                        'protocol': protocol,
                        'service': service_name,
                        'description': output[:1500],
                        'description_ar': f'رصد سكريبت الفحص {script_id} على المنفذ {port}: {output[:400]}',
                        'affects_confidentiality': True,
                        'affects_integrity': severity in ['critical', 'high'],
                        'affects_availability': severity == 'critical',
                        'cve': cve,
                    })

        return vulns


# ── Nikto Scanner ─────────────────────────────────────────────────────────────

class NiktoScanner:
    def __init__(self):
        self.nikto_path = getattr(settings, 'NIKTO_PATH', 'nikto')

    def scan(self, target: str, scan_type: str = 'quick',
             port: int = 80, ssl: bool = False,
             timeout: Optional[int] = None) -> dict:
        """Run Nikto web server scan using a cross-platform temp JSON file."""
        is_safe, reason = is_target_safe(target, resolve_dns=True)
        if not is_safe:
            raise SecurityError(reason)

        host = extract_host(target)
        profile = SCAN_PROFILES.get(scan_type, SCAN_PROFILES['quick'])
        timeout = timeout or settings.SCAN_TIMEOUT.get(scan_type, 300)

        tmp_file = tempfile.NamedTemporaryFile(suffix='.json', delete=False)
        tmp_path = tmp_file.name
        tmp_file.close()
        nikto_out_path = tmp_path.replace('\\', '/') if os.name == 'nt' else tmp_path

        if self.nikto_path.lower().endswith('.pl'):
            perl_bin = getattr(settings, 'PERL_PATH', 'perl')
            perl_inc = getattr(settings, 'NIKTO_PERL_INC', '')
            base_cmd = [perl_bin] + ([f'-I{perl_inc}'] if perl_inc else []) + [self.nikto_path]
        elif os.name == 'nt' and self.nikto_path.lower().endswith(('.cmd', '.bat')):
            base_cmd = ['cmd.exe', '/c', self.nikto_path]
        else:
            base_cmd = [self.nikto_path]

        cmd = base_cmd + [
            '-h', host,
            '-p', str(port),
            '-Format', 'json',
            '-o', nikto_out_path,
            '-nointeractive',
        ]
        if ssl:
            cmd.append('-ssl')
        cmd += profile['nikto_flags']

        logger.info(f"Starting Nikto: {' '.join(cmd)}")

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )

            raw = ''
            if os.path.exists(tmp_path) and os.path.getsize(tmp_path) > 0:
                with open(tmp_path, 'r', encoding='utf-8', errors='replace') as f:
                    raw = f.read()
            elif result.stdout:
                raw = result.stdout

            parsed = self._parse_output(raw, port=port)
            parsed['raw_command'] = ' '.join(cmd)
            return {'raw': raw or result.stderr, 'parsed': parsed}

        except subprocess.TimeoutExpired:
            raise ScanError(f"Nikto scan timed out after {timeout}s")
        except FileNotFoundError:
            raise ScanError(f"Nikto executable not found at '{self.nikto_path}'. Please install Nikto on the server.")
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    def _parse_output(self, output: str, port: int = 80) -> dict:
        """Parse Nikto JSON (or fallback text) output."""
        result = {'vulnerabilities': [], 'summary': {}}
        if not output or not output.strip():
            return result

        try:
            data = json.loads(output)
            # Nikto JSON can be a dict or list of host dicts
            host_obj = data[0] if isinstance(data, list) and data else data
            if isinstance(host_obj, dict):
                vulnerabilities = host_obj.get('vulnerabilities', [])
                for item in vulnerabilities:
                    vuln = self._normalize_nikto_item(item, default_port=port)
                    if vuln:
                        result['vulnerabilities'].append(vuln)

                result['summary'] = {
                    'target': host_obj.get('host', ''),
                    'port': host_obj.get('port', port),
                    'banner': host_obj.get('banner', ''),
                }
                return result
        except (json.JSONDecodeError, KeyError, TypeError) as e:
            logger.warning(f"Nikto JSON parse fallback to line parser: {e}")

        result['vulnerabilities'] = self._parse_text_output(output, port=port)
        return result

    def _normalize_nikto_item(self, item: dict, default_port: int = 80) -> Optional[dict]:
        """Convert a Nikto JSON item into unified ShieldHub vulnerability format."""
        if not item:
            return None

        message = item.get('msg', '') or item.get('message', '')
        if not message:
            return None

        osvdb = item.get('OSVDB', '') or item.get('id', '')
        url = item.get('url', '/')
        msg_lower = message.lower()

        severity = 'low'
        keywords_critical = ['sql injection', 'remote code execution', 'shellshock', 'rce']
        keywords_high = ['injection', 'xss', 'csrf', 'traversal', 'authentication bypass', 'admin', 'phpinfo', '.git', '.env']
        keywords_medium = ['outdated', 'default', 'exposed', 'disclosure', 'directory listing', 'header', 'x-frame-options', 'x-content-type', 'hsts', 'cookie']

        if any(k in msg_lower for k in keywords_critical):
            severity = 'critical'
        elif any(k in msg_lower for k in keywords_high):
            severity = 'high'
        elif any(k in msg_lower for k in keywords_medium):
            severity = 'medium'

        affects_conf = any(k in msg_lower for k in [
            'disclosure', 'information', 'directory', 'authentication', 'credential',
            'password', 'header', 'cookie', '.git', '.env', 'phpinfo'
        ])
        affects_integ = any(k in msg_lower for k in [
            'injection', 'xss', 'csrf', 'tampering', 'modification', 'x-frame-options'
        ])
        affects_avail = any(k in msg_lower for k in ['dos', 'denial', 'flood', 'crash'])
        if not (affects_conf or affects_integ or affects_avail):
            affects_conf = True

        cve_match = re.search(r'CVE-\d{4}-\d+', message, re.IGNORECASE)
        cve = cve_match.group().upper() if cve_match else ''

        return {
            'title': f'Web Finding: {message[:180]}',
            'title_ar': f'ملاحظة خادم ويب: {message[:160]}',
            'severity': severity,
            'source': 'nikto',
            'port': default_port,
            'protocol': 'tcp',
            'service': 'http',
            'path': url,
            'description': message,
            'description_ar': f'رصدت أداة Nikto على المسار {url}: {message}',
            'affects_confidentiality': affects_conf,
            'affects_integrity': affects_integ,
            'affects_availability': affects_avail,
            'cve': cve,
            'reference': f'OSVDB-{osvdb}' if osvdb else '',
        }

    def _parse_text_output(self, text: str, port: int = 80) -> list:
        """Fallback: Parse Nikto text output line by line."""
        vulns = []
        for line in text.splitlines():
            if line.startswith('+ ') and len(line) > 10:
                msg = line[2:].strip()
                if msg.startswith('Target ') or msg.startswith('Start Time:') or msg.startswith('End Time:'):
                    continue
                vulns.append(self._normalize_nikto_item({'msg': msg, 'url': '/'}, default_port=port))
        return [v for v in vulns if v]


# ── Custom Exceptions ─────────────────────────────────────────────────────────

class SecurityError(Exception):
    """Raised when a scan target violates security policy."""
    pass


class ScanError(Exception):
    """Raised when a scan fails due to technical issues."""
    pass
