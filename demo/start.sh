#!/usr/bin/env bash
# Podize demo okruzenje i proverava da je lanac ispravan.
#
#   demo/start.sh          restartuje sva tri servisa pa proveri
#   demo/start.sh check    samo proveri, nista ne dira
#
# Izlazni kod 0 znaci da je lanac spreman za merenje.

set -u

BACKEND_PORT=9600
STORAGE_PORT=9601
ALT_PORT=9602
LOG_DIR=/tmp

cd "$(dirname "$0")/.."

u_kontejnerima() {
    docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^diplomski-ebpf-backend$'
}

oslobodi() {
    local port=$1 pid
    pid=$(ss -ltnpH "sport = :$port" 2>/dev/null | grep -oP 'pid=\K[0-9]+' | head -1)
    if [ -n "$pid" ]; then
        echo "  oslobadjam port $port (pid $pid)"
        kill "$pid" 2>/dev/null || true
        sleep 0.3
    fi
}

pokreni() {
    local log=$1; shift
    setsid nohup "$@" > "$log" 2>&1 < /dev/null &
}

# Vraca HTTP kod, ili 000 ako servis ne odgovara.
kod() {
    local out
    out=$(curl -s -m 5 -o /dev/null -w "%{http_code}" "$1" 2>/dev/null)
    echo "${out:-000}"
}

greske=0
proveri() {
    local naziv=$1 url=$2 ocekivano=$3
    local dobijeno
    dobijeno=$(kod "$url")
    if [ "$dobijeno" = "$ocekivano" ]; then
        printf "  %-22s %s\n" "$naziv" "$dobijeno"
    else
        printf "  %-22s %s   OCEKIVANO %s\n" "$naziv" "$dobijeno" "$ocekivano"
        greske=$((greske + 1))
    fi
}

if [ "${1:-}" != "check" ]; then
    if u_kontejnerima; then
        # Gasenje po portu ovde ne bi pomoglo: restart politika bi vratila
        # kontejner i port bi ostao zauzet.
        echo "demo radi u kontejnerima, restartujem ih"
        docker-compose --profile demo restart > /dev/null 2>&1 \
            || docker compose --profile demo restart > /dev/null 2>&1
        sleep 3
    else
        echo "gasim staro"
        oslobodi "$BACKEND_PORT"
        oslobodi "$STORAGE_PORT"
        oslobodi "$ALT_PORT"

        echo "pokrecem servise"
        pokreni "$LOG_DIR/storage-$STORAGE_PORT.log" python3 demo/storage_service.py "$STORAGE_PORT"
        pokreni "$LOG_DIR/storage-$ALT_PORT.log"     python3 demo/storage_service.py "$ALT_PORT"
        sleep 2
        pokreni "$LOG_DIR/backend-$BACKEND_PORT.log" python3 demo/backend_service.py \
            "$BACKEND_PORT" "$STORAGE_PORT" "$ALT_PORT"
        sleep 2
    fi
fi

echo "provera lanca"
proveri "storage $STORAGE_PORT"  "http://127.0.0.1:$STORAGE_PORT/?size=100"          200
proveri "storage $ALT_PORT"      "http://127.0.0.1:$ALT_PORT/?size=100"              200
proveri "backend /work"          "http://127.0.0.1:$BACKEND_PORT/work"               200
proveri "backend ka alt"         "http://127.0.0.1:$BACKEND_PORT/work?target=alt"    200
proveri "backend sa payload-om"  "http://127.0.0.1:$BACKEND_PORT/work?size=100000"   200

if [ "$greske" -ne 0 ]; then
    echo
    echo "lanac NIJE ispravan ($greske od 5)."
    echo "404 na /work znaci da je na $BACKEND_PORT storage umesto backend-a."
    echo "500 na /work znaci da backend ne moze da dobije storage."
    echo "logovi: $LOG_DIR/backend-$BACKEND_PORT.log, $LOG_DIR/storage-*.log"
    exit 1
fi

echo
echo "lanac je ispravan, okruzenje je spremno za merenje."
