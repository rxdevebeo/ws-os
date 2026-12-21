import json
import os

from django.contrib.auth.models import User
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt

from .models import Note


def index(request):
    return JsonResponse({
        "hello": "django on wsos",
        "instance": os.environ.get("WSOS_INSTANCE"),
        "users": User.objects.count(),
    })


@csrf_exempt
def notes(request):
    if request.method == "POST":
        Note.objects.create(text=json.loads(request.body)["text"])
    return JsonResponse({"notes": list(Note.objects.order_by("id").values_list("text", flat=True))})
