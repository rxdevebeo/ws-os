"""Spring PetClinic в машинном коде (GraalVM native-image), статический файл musl."""
from group import App


class Recipe(App):
    # Выпусков у PetClinic нет: метки — коммиты ветки main.
    versions = ("500158f732419217507c7656904b8e6aa1bcc0d6", "3be767b4d6ebde5e331302c546d31a3e6884737c")
    services = ("pg",)
    health = "/actuator/health/readiness"

    def build(self, b):
        b.unpack(f"https://github.com/spring-projects/spring-petclinic/archive/{b.v}.tar.gz", to="src", strip=1)
        b.sh("""mkdir -p /srv/apps/m2; docker run --rm -v "$PWD/src":/src -v /srv/apps/m2:/root/.m2 -w /src -e NATIVE_IMAGE_OPTIONS="--static --libc=musl --parallelism=6 -J-Xmx9g" --entrypoint bash \
ghcr.io/graalvm/native-image-community:25-muslib -c './mvnw -q -B -Pnative -DskipTests -Dcheckstyle.skip -Dspring-javaformat.skip native:compile'
install -m 755 src/target/spring-petclinic $OUT/petclinic; ! readelf -lW $OUT/petclinic | grep -q INTERP""")

    def programs(self, v):
        env = {"SERVER_PORT": "{PORT}", "SERVER_ADDRESS": "127.0.0.1", "SPRING_SQL_INIT_MODE": "always", "SERVER_TOMCAT_BASEDIR": "/tmp"}
        env |= {"SPRING_DATASOURCE_URL": "jdbc:h2:file:/data/pet"} if v == "l" else {
            "DATABASE": "postgres", "SPRING_DATASOURCE_URL": f"jdbc:postgresql://{self.target.host}:5432/petclinic", "SPRING_DATASOURCE_USERNAME": "petclinic", "SPRING_DATASOURCE_PASSWORD": self.pw}
        return {"": dict(profile="native", command=["/app/petclinic/petclinic", "-Xmx256m"], env=env, file_locks=True, memory_mib=512)}

    def setup(self, s): ...

    def main(self, s):
        self.write(s, "Hello")
        s.http("GET", "/owners?lastName=Hello").find("(Hello)")
        s.http("GET", "/vets.html").find("(James Carter)")
        s.http("GET", "/").find("(Welcome)")

    def write(self, s, mark):
        s.http("POST", "/owners/new", form={"firstName": "A", "lastName": mark, "address": "street 1", "city": "Town", "telephone": "1234567890"}, timeout=15)

    def has(self, s, mark):
        a = s.http("GET", f"/owners?lastName={mark}")
        return "has not been found" not in a.text and mark in a.text
