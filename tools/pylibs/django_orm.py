# Django без сервера: ORM на SQLite, шаблон, тестовый клиент.
import django
from django.conf import settings
settings.configure(DEBUG=False, SECRET_KEY="x", ALLOWED_HOSTS=["*"], ROOT_URLCONF=__name__,
    DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": "dj.db"}},
    INSTALLED_APPS=["django.contrib.contenttypes"],
    TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates"}])
django.setup()
from django.db import connection, models
from django.http import HttpResponse
from django.template import Template, Context
from django.urls import path
from django.test import Client
class Note(models.Model):
    text = models.TextField()
    class Meta:
        app_label = "contenttypes"
with connection.schema_editor() as s:
    s.create_model(Note)
Note.objects.bulk_create([Note(text=f"n{i}") for i in range(500)])
def view(request):
    return HttpResponse(Template("{{ n }} notes").render(Context({"n": Note.objects.count()})))
urlpatterns = [path("", view)]
print(Client().get("/").content)
