# Подключается из сценариев облачных стендов: вызов API облака.
#
# API облака бывает недоступен минутами (1 января 2027 Hetzner отвечал 503 и
# 504). Без повтора уборка стенда не видит своих серверов, и они остаются
# платными.

# cloud_api БАЗА ТОКЕН МЕТОД ПУТЬ [JSON] — тело ответа; при отказе код 22 и
# тело с объяснением. GET и DELETE при отказе самого API повторяются до
# CLOUD_API_WAIT секунд. POST не повторяется: сервер мог уже создаться.
cloud_api() {
    local out code body until=$((SECONDS + ${CLOUD_API_WAIT:-900})) warned=
    while :; do
        out=$(curl --silent --show-error --max-time 60 -X "$3" -H @<(printf 'Authorization: Bearer %s\n' "$2") \
            -H "Content-Type: application/json" ${5:+--data "$5"} -w '\n%{http_code}' "$1$4") || true
        code=${out##*$'\n'} body=${out%$'\n'*}
        [[ $code != 2?? ]] || { printf '%s\n' "$body"; return 0; }
        # Повтор после ответа, который потерялся: уже удалено.
        [[ $3 != DELETE || $code != 404 || -z $warned ]] || return 0
        [[ $3 == GET || $3 == DELETE ]] && [[ $code == 000 || $code == 408 || $code == 429 || $code == 5?? ]] &&
            ((SECONDS < until)) || break
        [[ -n $warned ]] || echo "API облака: $3 $4: код $code, повторяю" >&2
        warned=1
        sleep "${CLOUD_API_PAUSE:-10}"
    done
    printf '%s\n' "$body"
    echo "API облака: $3 $4: код $code" >&2
    return 22
}

# hapi МЕТОД ПУТЬ [JSON] — API Hetzner Cloud.
hapi() { cloud_api "${HETZNER_API:-https://api.hetzner.cloud/v1}" "$HETZNER_API_TOKEN" "$@"; }

# left_of ВИД... — что осталось от стенда (`ids` сценария). Список не получен —
# это не «ничего не осталось».
left_of() {
    local kind found
    for kind in "$@"; do
        found=$(ids "$kind") || found="$kind: список не получен"
        [[ -z $found ]] || echo "$found"
    done
}
