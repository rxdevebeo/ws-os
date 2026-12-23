"""Mattermost: команда, канал, сообщения, файл, поиск."""
from group import App


class Recipe(App):
    versions = ("12.1.2", "12.2.1")
    services = ("pg", "smtp")
    variants = ("p",)
    public = True
    health = "/api/v4/system/ping"
    usual = r"client/root\.html refused"  # при каждом запуске переписывает адрес сайта в странице

    def build(self, b):
        b.image(f"mattermost/mattermost-team-edition:{b.v}", ("/mattermost", "mm"))
        b.sh("rm -rf $OUT/mm/{logs,data,plugins,client/plugins,prepackaged_plugins}; find $OUT/mm/client -name '*.map' -delete; mkdir -p $OUT/mm/{data,logs,plugins,client/plugins}")

    def programs(self, v):
        t = self.target
        tls = "sslmode=verify-full&sslrootcert=/etc/stand-ca.pem" if t.public else "sslmode=disable"
        env = {"MM_SQLSETTINGS_DRIVERNAME": "postgres", "MM_SQLSETTINGS_DATASOURCE": f"postgres://mattermost:{self.pw}@{t.host}:5432/mattermost?{tls}&connect_timeout=10",
               "MM_CONFIG": "/data/config.json", "MM_SERVICESETTINGS_LISTENADDRESS": "127.0.0.1:{PORT}", "MM_SERVICESETTINGS_SITEURL": self.site,
               "MM_FILESETTINGS_DIRECTORY": "/data/files/", "MM_LOGSETTINGS_ENABLEFILE": "false", "MM_PLUGINSETTINGS_ENABLE": "false",
               "MM_TEAMSETTINGS_ENABLEOPENSERVER": "true", "MM_SERVICESETTINGS_ENABLELOCALMODE": "false", "MM_LOGSETTINGS_ENABLEDIAGNOSTICS": "false",
               "MM_EMAILSETTINGS_SMTPSERVER": "10.78.1.20", "MM_EMAILSETTINGS_SMTPPORT": "1025", "MM_METRICSSETTINGS_ENABLE": "false"}
        return {"": dict(profile="cgo", command=["/app/mattermost/mm/bin/mattermost", "server"], env=env, memory_mib=1024)}

    def setup(self, s):
        user = {"login_id": "root1", "password": s.admin}
        s.http("POST", "/api/v4/users", {"email": "root1@apps.test", "username": "root1", "password": user["password"]}, ok=None)
        a = s.http("POST", "/api/v4/users/login", user)
        s.http.headers["Authorization"] = "Bearer " + a.headers["Token"]
        s.http.jar.clear()
        s.http("POST", "/api/v4/teams", {"name": "team1", "display_name": "Team", "type": "O"}, ok=None)
        s.team = s.http("GET", "/api/v4/teams/name/team1").json["id"]
        s.channel = s.http("GET", f"/api/v4/teams/{s.team}/channels/name/town-square").json["id"]

    def main(self, s):
        f = s.http("POST", f"/api/v4/files?channel_id={s.channel}", form={"channel_id": s.channel}, files={"files": ("a.txt", b"hello file", "text/plain")}).json
        s.http("POST", "/api/v4/posts", {"channel_id": s.channel, "message": "searchable needle", "file_ids": [f["file_infos"][0]["id"]]})
        assert s.http("GET", f"/api/v4/files/{f['file_infos'][0]['id']}").body == b"hello file"
        assert s.http("POST", f"/api/v4/teams/{s.team}/posts/search", {"terms": "needle", "is_or_search": False}).json["order"]
        s.http("GET", "/").find(r"(<html)")

    def write(self, s, mark):
        s.http("POST", "/api/v4/posts", {"channel_id": s.channel, "message": mark}, timeout=10)

    def has(self, s, mark):
        return bool(s.http("POST", f"/api/v4/teams/{s.team}/posts/search", {"terms": mark, "is_or_search": False}).json["order"])
