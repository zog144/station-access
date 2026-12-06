import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "zog.station_access.project.settings")
from django.core.wsgi import get_wsgi_application
from .managed_settings_report import wrap_wsgi
application = wrap_wsgi(get_wsgi_application())
