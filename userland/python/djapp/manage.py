#!/usr/bin/env python3
# Django на WS-OS: `manage.py migrate` — задание before (манифест),
# `manage.py collectstatic` — при сборке rootfs (tools/py-rootfs.sh).
import os, sys

if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "djsite.settings")
    from django.core.management import execute_from_command_line
    execute_from_command_line(sys.argv)
