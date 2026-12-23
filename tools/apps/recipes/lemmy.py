"""Lemmy: сообщество, публикация, комментарий; без картинок (pict-rs) и федерации."""
from group import App

# Настройки Lemmy читает только из файла: порт и пароль дописывает задание.
CONFIG = """import json, os
e = os.environ
json.dump({"hostname": "lemmy.apps.test", "bind": "127.0.0.1", "port": int(e["LEMMY_PORT"]), "tls_enabled": False, "database": {"uri": e["LEMMY_DATABASE_URL"], "pool_size": 10},
           "setup": {"admin_username": "root1", "admin_password": e["ADMIN_PASSWORD"], "site_name": "Stand"}}, open("/data/lemmy.hjson", "w"))
"""


class Recipe(App):
    versions = ("0.19.21", "0.19.22")
    services = ("pg",)
    variants = ("p",)
    health = "/api/v3/site"

    def build(self, b):
        b.image(f"dessalines/lemmy:{b.v}", ("/usr/local/bin/lemmy_server", "lemmy_server"))
        # Библиотеки, кроме самой glibc: она новее в базе группы.
        b.sh("""docker run --rm --user 0 --entrypoint sh -v $OUT:/o dessalines/lemmy:$V -c 'mkdir -p /o/lib; ldd /usr/local/bin/lemmy_server | while read n a p x; do case $n in libc.so*|libm.so*|libresolv*|linux-vdso*|/lib64*) ;; *) cp -L $p /o/lib/$n;; esac; done'""")
        (b.out / "config.py").write_text(CONFIG)

    def programs(self, v):
        env = {"LEMMY_DATABASE_URL": f"postgresql://lemmy:{self.pw}@{self.target.host}:5432/lemmy", "LEMMY_CONFIG_LOCATION": "/data/lemmy.hjson", "LD_LIBRARY_PATH": "/app/lemmy/lib", "RUST_LOG": "warn"}
        return {"": dict(profile="cgo", command=["/app/lemmy/lemmy_server"], env=env, memory_mib=384, seal_keep=["listen"]),
                "config": dict(job=True, profile="python", command=["/usr/local/bin/python3.14", "/app/lemmy/config.py"], env=env | {"LEMMY_PORT": "{PORT}", "ADMIN_PASSWORD": self.pw})}

    def setup(self, s):
        s.http.headers["Authorization"] = "Bearer " + s.http("POST", "/api/v3/user/login", {"username_or_email": "root1", "password": s.pw}).json["jwt"]
        # По умолчанию — шесть публикаций за десять минут с одного адреса.
        s.http("PUT", "/api/v3/site", {f"rate_limit_{k}": 9999 for k in ("message", "post", "comment", "search")} | {f"rate_limit_{k}_per_second": 1 for k in ("message", "post", "comment", "search")})
        if "place" not in s.memo:
            s.http("POST", "/api/v3/community", {"name": "stand", "title": "Stand"}, ok=None)
            s.memo["place"] = s.http("GET", "/api/v3/community?name=stand").json["community_view"]["community"]["id"]

    def main(self, s):
        p = s.http("POST", "/api/v3/post", {"name": "hello post", "community_id": s.memo["place"], "body": "text"}).json["post_view"]["post"]["id"]
        s.http("POST", "/api/v3/comment", {"content": "hello comment", "post_id": p})
        assert s.http("GET", f"/api/v3/comment/list?post_id={p}").json["comments"][0]["comment"]["content"] == "hello comment"
        assert self.has(s, "hello post")

    def write(self, s, mark):
        s.http("POST", "/api/v3/post", {"name": mark, "community_id": s.memo["place"]}, timeout=15)

    def has(self, s, mark):
        return any(p["post"]["name"] == mark for p in s.http("GET", f"/api/v3/search?q={mark.replace(' ', '%20')}&type_=Posts").json["posts"])
