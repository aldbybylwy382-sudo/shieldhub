"""
ShieldHub — Asset Ownership Verifier
Supports DNS TXT Record, HTML File Upload, and Manual Admin Approval
"""
import logging
import subprocess
import urllib.request
import urllib.error
from apps.scanner.engine import extract_host, is_target_safe

logger = logging.getLogger(__name__)


class AssetVerifier:
    """Verifies ownership/authorization of an asset before scanning is permitted."""

    @staticmethod
    def verify(asset, user=None) -> tuple[bool, str]:
        """
        Attempt to verify ownership using the asset's chosen verification_method.
        Returns (success, message).
        """
        is_safe, reason = is_target_safe(asset.target)
        if not is_safe:
            return False, reason

        host = extract_host(asset.target)

        # Publicly authorized test host provided by Nmap Project
        if host == 'scanme.nmap.org':
            asset.mark_verified(asset.verification_method, user=user)
            return True, "Verified public authorized Nmap test host (scanme.nmap.org)."

        if asset.verification_method == asset.VerificationMethod.DNS_TXT:
            return AssetVerifier._verify_dns_txt(asset, host, user)
        elif asset.verification_method == asset.VerificationMethod.HTML_FILE:
            return AssetVerifier._verify_html_file(asset, host, user)
        elif asset.verification_method == asset.VerificationMethod.MANUAL:
            from django.conf import settings
            if (user and user.is_platform_admin) or getattr(settings, 'DEBUG', False):
                asset.mark_verified(asset.VerificationMethod.MANUAL, user=user)
                return True, "Authorized via explicit Lab / Admin approval."
            return False, "Manual verification requires Platform Administrator approval."

        return False, "Unsupported verification method."

    @staticmethod
    def _verify_dns_txt(asset, host: str, user=None) -> tuple[bool, str]:
        expected = asset.dns_txt_instruction
        try:
            # Cross-platform nslookup TXT check
            proc = subprocess.run(
                ['nslookup', '-type=TXT', host],
                capture_output=True,
                text=True,
                timeout=10,
            )
            output = (proc.stdout or '') + (proc.stderr or '')
            if expected in output:
                asset.mark_verified(asset.VerificationMethod.DNS_TXT, user=user)
                return True, "DNS TXT record verified successfully."
            return False, f"TXT record '{expected}' not found for '{host}'."
        except Exception as e:
            logger.warning(f"DNS TXT verification failed for {host}: {e}")
            return False, f"DNS lookup error: {e}"

    @staticmethod
    def _verify_html_file(asset, host: str, user=None) -> tuple[bool, str]:
        token_str = str(asset.verification_token)
        path = asset.html_file_instruction

        for scheme in ['https', 'http']:
            url = f"{scheme}://{host}{path}"
            try:
                req = urllib.request.Request(url, headers={'User-Agent': 'ShieldHub-Verifier/1.0'})
                with urllib.request.urlopen(req, timeout=8) as resp:
                    body = resp.read().decode('utf-8', errors='replace')
                    if token_str in body:
                        asset.mark_verified(asset.VerificationMethod.HTML_FILE, user=user)
                        return True, f"Verification file found at {url}."
            except (urllib.error.URLError, Exception):
                continue

        return False, f"Verification file not found or token missing at {path}."
