"""
ShieldHub — Context Processor
"""
from django.conf import settings


def user_context(request):
    ctx = {'is_debug': getattr(settings, 'DEBUG', False)}
    if not request.user.is_authenticated:
        return ctx
    ctx.update({
        'user_org': request.user.organization,
        'user_role': request.user.role,
    })
    return ctx
