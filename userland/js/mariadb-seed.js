// Каталог данных MariaDB на диске при первом старте (manifests/mariadb.toml).
// Копия — под другим именем и переименованием: прерванная не останется.
import { cpSync, existsSync, renameSync } from "node:fs";

const dir = process.env.MYSQL_DIR ?? "/data/mysql";
if (!existsSync(dir)) {
  cpSync("/app/mysql-seed", `${dir}.new`, { recursive: true, force: true });
  renameSync(`${dir}.new`, dir);
  console.log("mariadb-seed: data directory created");
}
