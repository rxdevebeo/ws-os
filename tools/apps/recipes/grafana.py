"""Grafana: папки, панели, заметки. Плагины бэкенда — отдельные процессы, их нет."""
import base64
from group import App


class Recipe(App):
    versions = ("13.3.4", "13.4.1")
    services = ("pg",)
    public = True
    health = "/api/health"

    def build(self, b):
        b.image(f"grafana/grafana:{b.v}", ("/usr/share/grafana", "home"))
        b.sh("rm -rf $OUT/home/{data,docs,storybook,packaging}; find $OUT/home/public -name '*.map' -delete")

    def programs(self, v):
        env = {"GF_PATHS_DATA": "/data", "GF_PATHS_LOGS": "/data/log", "GF_PATHS_PLUGINS": "/data/plugins",
               "GF_SERVER_HTTP_ADDR": "127.0.0.1", "GF_SERVER_HTTP_PORT": "{PORT}", "GF_SECURITY_ADMIN_PASSWORD": self.pw, "GF_LOG_MODE": "console",
               "GF_ANALYTICS_REPORTING_ENABLED": "false", "GF_ANALYTICS_CHECK_FOR_UPDATES": "false", "GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES": "false",
               "GF_PLUGINS_PREINSTALL_DISABLED": "true", "GF_NEWS_NEWS_FEED_ENABLED": "false", "GF_PLUGINS_PUBLIC_KEY_RETRIEVAL_DISABLED": "true"}
        if v == "p":
            t = self.target
            env |= {"GF_DATABASE_TYPE": "postgres", "GF_DATABASE_HOST": f"{t.host}:5432", "GF_DATABASE_NAME": "grafana", "GF_DATABASE_USER": "grafana",
                    "GF_DATABASE_PASSWORD": self.pw, "GF_DATABASE_SSL_MODE": "disable"}
            if t.public:
                env |= {"GF_DATABASE_SSL_MODE": "verify-full", "GF_DATABASE_CA_CERT_PATH": "/etc/stand-ca.pem"}
        else:
            env["GF_DATABASE_WAL"] = "true"
        return {"": dict(command=["/app/grafana/home/bin/grafana", "server", "--homepath", "/app/grafana/home"], env=env, file_locks=True, memory_mib=768)}

    def setup(self, s):
        s.http.headers["Authorization"] = "Basic " + base64.b64encode(f"admin:{s.pw}".encode()).decode()
        s.http("GET", "/api/org")

    def main(self, s):
        s.http("POST", "/api/folders", {"uid": "f1", "title": "Folder"}, ok=(200, 409, 412))
        s.http("POST", "/api/dashboards/db", {"folderUid": "f1", "overwrite": True, "dashboard": {"uid": "d1", "title": "Board", "panels": [
            {"type": "timeseries", "title": "p", "gridPos": {"h": 8, "w": 12, "x": 0, "y": 0}, "targets": []}]}})
        assert any(x["uid"] == "d1" for x in s.http("GET", "/api/search?query=Board").json)
        s.http("GET", "/login").find(r"(grafanaBootData)")
        s.http("POST", "/api/datasources", {"name": "test", "type": "testdata", "access": "proxy", "uid": "td"}, ok=(200, 409))
        assert s.http("GET", "/api/plugins?embedded=0").json

    def write(self, s, mark):
        s.http("POST", "/api/annotations", {"text": mark, "tags": [mark]}, timeout=10)

    def has(self, s, mark):
        return bool(s.http("GET", f"/api/annotations?tags={mark}").json)
