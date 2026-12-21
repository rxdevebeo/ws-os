# Клиенты: redis-py (к локальному Redis), httpx, requests, aiohttp (к локальному HTTP),
# psycopg и asyncpg — только импорт и попытка соединения (сервера PostgreSQL нет).
import asyncio, sys, redis, httpx, requests, aiohttp, psycopg, asyncpg
port, url = int(sys.argv[1]), sys.argv[2]
r = redis.Redis(port=port); r.set("k", "v"); print(r.get("k"))
print(httpx.get(url).status_code, requests.get(url).status_code)
async def main():
    async with aiohttp.ClientSession() as s:
        async with s.get(url) as resp: print(resp.status)
    try: await asyncpg.connect("postgresql://u@127.0.0.1:1/db", timeout=1)
    except Exception as e: print("asyncpg", type(e).__name__)
asyncio.run(main())
try: psycopg.connect("host=127.0.0.1 port=1 user=u connect_timeout=1")
except Exception as e: print("psycopg", type(e).__name__)
