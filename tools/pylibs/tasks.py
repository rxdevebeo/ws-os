# Задачи для celery и dramatiq с брокером Redis (порт — из окружения REDIS_PORT).
import os
from celery import Celery
import dramatiq
from dramatiq.brokers.redis import RedisBroker
url = f"redis://127.0.0.1:{os.environ['REDIS_PORT']}/0"
app = Celery("tasks", broker=url, backend=url)
@app.task
def add(a, b):
    return a + b
dramatiq.set_broker(RedisBroker(url=url))
@dramatiq.actor
def mul(a, b):
    print("mul", a * b)
