#!/usr/bin/env bash
# Поверхность недоверенных байт, которую можно проверить без машины.
# Ядро эти решения не содержит: они вынесены в хостовые крейты, и падение
# теста — расхождение с тем, на что ядро полагается.
#
#   http1     разбор HTTP/1.1 входной точки (запрос, chunked, перезапись)
#   control   предел, очередь, доля, автомат отключения
#   manifest  манифест и граница подписи выпуска (release set)
#   files     хранилище /files: сбой на каждой записи, место удалённых, порча
#   store     хранилище /db: то же, плюс дерево блоков и журнал страниц
#   vmarea    области памяти против модели
#   tmpfs     дерево файлов и cpio
#   sigframe  кадр сигнала и rt_sigreturn
#   sshmon    граница с процессом SSH: вход и консоль без подписи клиента
#
# То, что живёт только в ядре, этот скрипт не заменяет. Там отдельные
# прогоны в QEMU, и критерий один: ядро не останавливается, /healthz отвечает.
#   tools/test-hostile.sh    программа в кольце 3 бьёт в системные вызовы
#                            (close_range, число событий epoll, закрытый fd)
#   tools/test-sysfuzz.sh    случайные вызовы
#   tools/test-gateway.sh    входная точка: контрабанда, очередь, вытеснение
#   tools/test-filter.sh     белые списки и решения по адресам
#   tools/test-guard.sh      медленный клиент и лимиты сервера ядра
# Минута фаззинга каждой хостовой цели: tools/fuzz.sh <цель> 60
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
cargo test -q --offline \
    -p wsos-http1 -p wsos-control -p wsos-manifest -p wsos-approval -p wsos-store -p wsos-cipher -p wsos-files \
    -p wsos-vmarea -p wsos-tmpfs -p wsos-sigframe -p wsos-sshmon \
    --target-dir "$WSOS_TARGET_DIR/host"
echo "ok   surface: хостовые разборы недоверенных байт"
