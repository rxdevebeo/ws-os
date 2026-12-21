# WS-OS: Healthchecks через ASGI на uvicorn в одном процессе вместо gunicorn
# с воркерами (docker/run.sh проекта). Код проекта не меняется.
import os

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "hc.settings")
from django.core.asgi import get_asgi_application  # noqa: E402

application = get_asgi_application()
