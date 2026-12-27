"""
ShieldHub URL Configuration
"""
from pathlib import Path
from django.contrib import admin
from django.http import HttpResponse
from django.urls import path, include
from django.conf import settings
from django.conf.urls.static import static
from django.conf.urls.i18n import i18n_patterns
from drf_spectacular.views import SpectacularAPIView, SpectacularSwaggerView, SpectacularRedocView


def service_worker_view(request):
    sw_path = Path(settings.BASE_DIR) / 'static' / 'js' / 'sw.js'
    content = sw_path.read_text(encoding='utf-8') if sw_path.exists() else ''
    resp = HttpResponse(content, content_type='application/javascript; charset=utf-8')
    resp['Service-Worker-Allowed'] = '/'
    resp['Cache-Control'] = 'no-cache'
    return resp

# API URLs (non-i18n)
api_urlpatterns = [
    path('api/schema/', SpectacularAPIView.as_view(), name='schema'),
    path('api/docs/', SpectacularSwaggerView.as_view(url_name='schema'), name='swagger-ui'),
    path('api/redoc/', SpectacularRedocView.as_view(url_name='schema'), name='redoc'),
    path('api/auth/', include('apps.accounts.api_urls')),
    path('api/organizations/', include('apps.organizations.api_urls')),
    path('api/assets/', include('apps.assets.api_urls')),
    path('api/scanner/', include('apps.scanner.api_urls')),
    path('api/results/', include('apps.results.api_urls')),
    path('api/reports/', include('apps.reports.api_urls')),
    path('api/subscriptions/', include('apps.subscriptions.api_urls')),
]

# Web UI URLs (i18n-aware)
urlpatterns = i18n_patterns(
    path('admin/', admin.site.urls),
    path('accounts/', include('apps.accounts.urls')),
    path('dashboard/', include('apps.accounts.dashboard_urls')),
    path('organizations/', include('apps.organizations.urls')),
    path('assets/', include('apps.assets.urls')),
    path('scanner/', include('apps.scanner.urls')),
    path('results/', include('apps.results.urls')),
    path('reports/', include('apps.reports.urls')),
    path('subscriptions/', include('apps.subscriptions.urls')),
    path('audit/', include('apps.audit.urls')),
    path('admin-panel/', include('apps.organizations.admin_urls')),
    prefix_default_language=False,
) + api_urlpatterns

urlpatterns += [
    path('sw.js', service_worker_view, name='service_worker'),
    path('i18n/', include('django.conf.urls.i18n')),
    path('', include('apps.accounts.home_urls')),
]

if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
    urlpatterns += static(settings.STATIC_URL, document_root=settings.STATIC_ROOT)
