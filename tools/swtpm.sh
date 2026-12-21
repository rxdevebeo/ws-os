# TPM 2.0 для тестов в QEMU (swtpm): source tools/swtpm.sh; start_tpm КАТАЛОГ
# запускает его и задаёт TPM для tools/qemu.sh, stop_tpm останавливает. PCR
# сбрасываются с каждым запуском QEMU. QEMU, завершаясь сам, останавливает и
# swtpm — для следующей загрузки он запускается снова.
start_tpm() {
    mkdir -p "$1"
    # Путь сокета — не длиннее 107 байт, поэтому он отдельно от каталога теста.
    tpm_dir=$(mktemp -d)
    (
        trap 'kill "$child" 2>/dev/null; wait "$child" 2>/dev/null; exit 0' TERM
        while :; do
            swtpm socket --tpm2 --tpmstate "dir=$1" --ctrl "type=unixio,path=$tpm_dir/sock" \
                --flags not-need-init,startup-clear &
            child=$!
            wait "$child" || true
            sleep .1
        done
    ) >"$1/log" 2>&1 &
    tpm_pid=$!
    for ((i = 0; i < 50; i++)); do
        [[ -S $tpm_dir/sock ]] && { export TPM=$tpm_dir/sock; return 0; }
        sleep .1
    done
    return 1
}
stop_tpm() {
    [[ -n ${tpm_pid:-} ]] || return 0
    kill "$tpm_pid" 2>/dev/null || true
    wait "$tpm_pid" 2>/dev/null || true
    rm -f "${tpm_dir:?}/sock"
    rmdir "${tpm_dir:?}" 2>/dev/null || true
    tpm_pid=
    unset TPM
}
