"""
ShieldHub — Enterprise Security Headers Middleware
Adds defense-in-depth HTTP headers (CSP, Referrer-Policy, Permissions-Policy, nosniff).
"""


class SecurityHeadersMiddleware:
    CSP_POLICY = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net; "
        "font-src 'self' https://fonts.gstatic.com https://cdn.jsdelivr.net data:; "
        "img-src 'self' data: blob:; "
        "connect-src 'self'; "
        "frame-src 'self'; "
        "frame-ancestors 'self'; "
        "object-src 'none'; "
        "base-uri 'self';"
    )

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response.setdefault('X-Content-Type-Options', 'nosniff')
        response.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
        response.setdefault('Permissions-Policy', 'geolocation=(), microphone=(), camera=()')
        response.setdefault('Cross-Origin-Opener-Policy', 'same-origin')
        # Keep Swagger/Redoc functional while enforcing strict CSP across all app pages
        if not request.path.startswith(('/api/docs', '/api/redoc')):
            response.setdefault('Content-Security-Policy', self.CSP_POLICY)
        return response
