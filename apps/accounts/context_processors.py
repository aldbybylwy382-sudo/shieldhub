"""
ShieldHub — Context Processor
"""
def user_context(request):
    if not request.user.is_authenticated:
        return {}
    return {
        'user_org': request.user.organization,
        'user_role': request.user.role,
    }
