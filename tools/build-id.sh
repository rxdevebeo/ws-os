# Из каких исходников сборка: WSOS_COMMIT и WSOS_COMMIT_DATE для ядра
# (kernel/src/about.rs). Подключается через `source` из корня репозитория.
# Заданные снаружи не меняются: так собирают копию без .git. Нет git —
# ядро скажет `unknown`.
#
# `+dirty` — правлены файлы под контролем Git; документы, программы
# и сайт в ядро не входят. Индекс не пишется: рядом может работать другой git.
if [[ -z ${WSOS_COMMIT:-} ]] && WSOS_COMMIT=$(git rev-parse HEAD 2>/dev/null); then
    WSOS_COMMIT_DATE=$(TZ=UTC git show -s --format=%cd --date=format-local:%Y-%m-%d HEAD)
    [[ -z $(GIT_OPTIONAL_LOCKS=0 git status --porcelain -uno -- . ':!docs' ':!userland' ':!site' ':!*.md') ]] ||
        WSOS_COMMIT+=+dirty
fi
export WSOS_COMMIT=${WSOS_COMMIT:-} WSOS_COMMIT_DATE=${WSOS_COMMIT_DATE:-}
