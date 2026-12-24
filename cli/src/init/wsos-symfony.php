<?php
// Written by wsos init, runs before bin/console and public/index.php: the
// variables come from wsos.toml, the file .env is not in the release. The web
// server of PHP does not put them into $_SERVER, where Symfony looks.
$_SERVER += getenv();
$_SERVER['APP_RUNTIME_OPTIONS'] = ['disable_dotenv' => true];
