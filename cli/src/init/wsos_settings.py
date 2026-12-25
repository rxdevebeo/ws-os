"""Settings for WS-OS, written by wsos init: those of the project and what differs on the server."""
import importlib.util
import os

import django

from PROJECT import *  # noqa: F401,F403

_all = globals()

DEBUG = False
# The secret django_secret: ssh HOST secret set app django_secret < FILE
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "")

_hosts = os.environ.get("SITE_HOSTS", "").split()
if _hosts:
    ALLOWED_HOSTS = [*_hosts, "127.0.0.1", "localhost"]
    CSRF_TRUSTED_ORIGINS = [f"https://{h}" for h in _hosts]
elif not _all.get("ALLOWED_HOSTS"):
    ALLOWED_HOSTS = ["*"]
# HTTPS ends at the gateway of WS-OS; it replaces this header if a client sends one.
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

# Only /data survives a restart: the files of the project are read-only.
for _db in _all.get("DATABASES", {}).values():
    if _db.get("ENGINE") == "django.db.backends.sqlite3":
        _db["NAME"] = "/data/" + os.path.basename(str(_db.get("NAME") or "db.sqlite3"))
        _options = _db.setdefault("OPTIONS", {})
        _options.setdefault("timeout", 10)
        if django.VERSION >= (5, 1):
            _options.setdefault("transaction_mode", "IMMEDIATE")
            _options.setdefault("init_command", "PRAGMA journal_mode=WAL")
if _all.get("MEDIA_ROOT"):
    MEDIA_ROOT = "/data/media"

# Static files, those of the admin too: without DEBUG Django does not serve them.
if importlib.util.find_spec("whitenoise") and not any("whitenoise" in m for m in _all.get("MIDDLEWARE", [])):
    MIDDLEWARE = list(_all.get("MIDDLEWARE", []))
    MIDDLEWARE.insert(int(MIDDLEWARE[:1] == ["django.middleware.security.SecurityMiddleware"]), "whitenoise.middleware.WhiteNoiseMiddleware")
    WHITENOISE_USE_FINDERS = True

# Errors go to the log: wsos logs HOST
if not _all.get("LOGGING"):
    LOGGING = {
        "version": 1,
        "disable_existing_loggers": False,
        "handlers": {"stderr": {"class": "logging.StreamHandler"}},
        "root": {"handlers": ["stderr"], "level": "WARNING"},
    }
