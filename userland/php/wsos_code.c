/* Расширение PHP: код — только из выпуска.
 *
 * noexec и печать скрипты не закрывают: их читает интерпретатор, и файл,
 * который злоумышленник записал в /data или /tmp, запустил бы первый же
 * include. Здесь компилируется только файл, настоящий путь которого (без
 * ссылок и «..») перечислен в wsos.code_dirs; отказ — строкой в лог.
 *
 *   wsos.code_dirs     каталоги и файлы через «:»; пусто — запрещено всё
 *   wsos.code_schemes  обёртки потоков через запятую, из которых код можно
 *                      (свои обёртки библиотек: они отдают код из памяти)
 *
 * Оба ключа меняет только php.ini и -d в command: ini_set их не трогает.
 * eval() остаётся: на нём держатся шаблоны.
 *
 * Сборка — tools/php-ext.sh. OPcache зовёт эту проверку, когда файла нет в
 * кэше: запрещённый туда не попадает, разрешённый проверяется один раз. */
#include "php.h"
#include "ext/standard/info.h"
#include <limits.h>
#include <stdlib.h>
#include <sys/stat.h>

static zend_op_array *(*next_compile)(zend_file_handle *file, int type);

ZEND_BEGIN_MODULE_GLOBALS(wsos_code)
    char *dirs;
    char *schemes;
ZEND_END_MODULE_GLOBALS(wsos_code)
ZEND_DECLARE_MODULE_GLOBALS(wsos_code)
#ifdef ZTS
#define CODE_G(v) ZEND_TSRMG(wsos_code_globals_id, zend_wsos_code_globals *, v)
#else
#define CODE_G(v) (wsos_code_globals.v)
#endif

PHP_INI_BEGIN()
    STD_PHP_INI_ENTRY("wsos.code_dirs", "/app:/usr/share/php84:/share/mariadb/seed.php", PHP_INI_SYSTEM, OnUpdateString, dirs, zend_wsos_code_globals, wsos_code_globals)
    STD_PHP_INI_ENTRY("wsos.code_schemes", "", PHP_INI_SYSTEM, OnUpdateString, schemes, zend_wsos_code_globals, wsos_code_globals)
PHP_INI_END()

/* Есть ли в списке через sep слово word длиной n. */
static bool listed(const char *list, char sep, const char *word, size_t n)
{
    while (list && *list) {
        const char *end = strchr(list, sep);
        size_t len = end ? (size_t)(end - list) : strlen(list);
        if (len == n && !strncasecmp(list, word, n)) {
            return true;
        }
        list += len + (end != NULL);
    }
    return false;
}

/* Лежит ли настоящий путь в одном из каталогов или назван сам: /app — это
 * /app и /app/…, но не /apple. */
static bool inside(const char *path)
{
    const char *list = CODE_G(dirs);
    while (list && *list) {
        const char *end = strchr(list, ':');
        size_t len = end ? (size_t)(end - list) : strlen(list), n = len;
        while (n > 1 && list[n - 1] == '/') {
            n--;
        }
        if (n > 1 && *list == '/' && !strncmp(path, list, n) && (path[n] == '/' || !path[n])) {
            return true;
        }
        list += len + (end != NULL);
    }
    return false;
}

/* Путь спрашивается у ядра, мимо кэша realpath: он помнит ответ
 * realpath_cache_ttl секунд, и ссылка на файл выпуска, подменённая файлом,
 * оставалась бы «выпуском». */
static bool file_allowed(const char *name)
{
    char full[MAXPATHLEN], real[PATH_MAX];
    if (*name != '/') {
        char cwd[MAXPATHLEN];
        if (!VCWD_GETCWD(cwd, sizeof cwd) || (size_t)snprintf(full, sizeof full, "%s/%s", cwd, name) >= sizeof full) {
            return false;
        }
        name = full;
    }
    return realpath(name, real) && inside(real);
}

/* phar:///app/x.phar/a.php: решает сам архив — первая часть пути, которая файл. */
static bool phar_allowed(const char *name)
{
    char path[MAXPATHLEN];
    zend_stat_t st;
    if (strlcpy(path, name, sizeof path) >= sizeof path) {
        return false;
    }
    for (char *at = path + (*path == '/');; *at++ = '/') {
        char *end = strchr(at, '/');
        at = end ? end : at + strlen(at);
        *at = 0;
        if (VCWD_STAT(path, &st) == 0 && S_ISREG(st.st_mode)) {
            return file_allowed(path);
        }
        if (!end) {
            return false;
        }
    }
}

static bool allowed(const char *name)
{
    size_t n = strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-.");
    if (n && !strncmp(name + n, "://", 3)) {
        if (n == 4 && !strncasecmp(name, "file", 4)) {
            return file_allowed(name + 7);
        }
        if (n == 4 && !strncasecmp(name, "phar", 4)) {
            return phar_allowed(name + 7);
        }
        return listed(CODE_G(schemes), ',', name, n);
    }
    /* data: бывает и без «//»; такого пути среди файлов выпуска нет. */
    return file_allowed(name);
}

static zend_op_array *code_compile(zend_file_handle *file, int type)
{
    zend_string *name = file->opened_path ? file->opened_path : file->filename;
    /* Нулевой байт внутри имени обрезал бы проверку, но не открытие. */
    if (name && strlen(ZSTR_VAL(name)) == ZSTR_LEN(name) && allowed(ZSTR_VAL(name))) {
        return next_compile(file, type);
    }
    char *line;
    spprintf(&line, 0, "wsos: %s is outside the release (wsos.code_dirs), not run as PHP", name ? ZSTR_VAL(name) : "a script without a name");
    for (char *c = line; *c; c++) {
        if ((unsigned char)*c < ' ') {
            *c = '?';
        }
    }
    if (!EG(current_execute_data)) {
        /* Сам запрошенный скрипт: ответ 500, эта же строка — в логе. */
        zend_string *text = zend_string_init(line, strlen(line), 0);
        efree(line);
        zend_error_noreturn(E_COMPILE_ERROR, "%s", ZSTR_VAL(text));
    }
    /* Мимо error_reporting и «@»: отказ виден всегда. */
    php_log_err(line);
    if (type == ZEND_REQUIRE || type == ZEND_REQUIRE_ONCE) {
        zend_throw_error(NULL, "%s", line);
    }
    efree(line);
    return NULL;
}

static PHP_GINIT_FUNCTION(wsos_code)
{
    memset(wsos_code_globals, 0, sizeof *wsos_code_globals);
}

/* Каталог сеансов на томе: PHP сам его не создаёт, а сеансы в /tmp не
 * переживают перезапуск и у каждого экземпляра свои. Файлы и вложенные каталоги
 * («N;/путь»), другое место и чужой обработчик — забота программы. */
static void session_dir(void)
{
    char *path = NULL;
    if (cfg_get_string("session.save_path", &path) == SUCCESS && path && strncmp(path, "/data/", 6) == 0) {
        mkdir(path, 0700); /* есть или нельзя — скажет сам session_start */
    }
}

static PHP_MINIT_FUNCTION(wsos_code)
{
    REGISTER_INI_ENTRIES();
    session_dir();
    next_compile = zend_compile_file;
    zend_compile_file = code_compile;
    return SUCCESS;
}

static PHP_MSHUTDOWN_FUNCTION(wsos_code)
{
    if (zend_compile_file == code_compile) {
        zend_compile_file = next_compile;
    }
    UNREGISTER_INI_ENTRIES();
    return SUCCESS;
}

static PHP_MINFO_FUNCTION(wsos_code)
{
    DISPLAY_INI_ENTRIES();
}

zend_module_entry wsos_code_module_entry = {
    STANDARD_MODULE_HEADER,
    "wsos_code",
    NULL,
    PHP_MINIT(wsos_code),
    PHP_MSHUTDOWN(wsos_code),
    NULL,
    NULL,
    PHP_MINFO(wsos_code),
    "1",
    PHP_MODULE_GLOBALS(wsos_code),
    PHP_GINIT(wsos_code),
    NULL,
    NULL,
    STANDARD_MODULE_PROPERTIES_EX
};
ZEND_GET_MODULE(wsos_code)
