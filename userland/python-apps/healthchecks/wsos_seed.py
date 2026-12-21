# WS-OS, задание после миграции: пользователь и проект с известным ключом
# API (для проверки теста). Повторный запуск ничего не меняет.
import os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "hc.settings")
import django  # noqa: E402

django.setup()
from django.contrib.auth.models import User  # noqa: E402
from hc.accounts.models import Project  # noqa: E402

user, created = User.objects.get_or_create(username="wsos", defaults={"email": "wsos@example.org"})
project, _ = Project.objects.get_or_create(owner=user, defaults={"name": "WS-OS"})
project.api_key = os.environ["HC_TEST_API_KEY"]
project.save()
print(f"seed: user {'created' if created else 'exists'}, project {project.code}")
