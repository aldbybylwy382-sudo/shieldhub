"""
Audit Log Middleware — Logs important HTTP operations
"""
from .models import log_action, AuditLog


class AuditLogMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.__class__._process_request(request)
        if response is None:
            response = self.get_response(request)
        return response

    @staticmethod
    def _process_request(request):
        return None  # We log in views, not middleware (to have context)

    @staticmethod
    def get_client_ip(request):
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            return x_forwarded_for.split(',')[0].strip()
        return request.META.get('REMOTE_ADDR')
