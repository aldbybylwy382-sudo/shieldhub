from django.apps import AppConfig
from django.utils.translation import gettext_lazy as _

class ScoringConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'apps.scoring'
    verbose_name = _('Scoring')
