#!/usr/bin/env bash
# Pusta svih pet scenarija iz sekcije 9, snima metrike posle svakog,
# i na kraju racuna detection rate i false positive rate.
#
#   ./merenja.sh              puna serija, 120s po scenariju
#   TRAJANJE=30 ./merenja.sh  skracena proba
#
# Agent se restartuje pred svaki scenario, da brojaci i referenca krenu
# od nule. Zato skripta trazi sudo.

set -u

# ALATI su skripte za obradu, REZ je izlaz. Razdvojeni su da bi vise serija
# moglo da ide jedna pored druge:  REZ=rezultati/s1 ./merenja.sh
ALATI=rezultati
REZ=${REZ:-rezultati}
PORT=9500
OPSEG="9600,9601,9602"
TRAJANJE=${TRAJANJE:-120}
STOPA=2

cd "$(dirname "$0")"
mkdir -p "$REZ"

# Bez argumenata ide cela serija; sa argumentima samo navedeni scenariji.
#   ./merenja.sh baseline
IZABRANI=("$@")
treba() {
    [ ${#IZABRANI[@]} -eq 0 ] && return 0
    local x
    for x in "${IZABRANI[@]}"; do
        [ "$x" = "$1" ] && return 0
    done
    return 1
}

# ss bez root-a ne prikazuje PID tudjeg procesa, a agent radi pod sudo.
agent_pid() {
    pgrep -f "^python3 main\.py$" | head -1
}

port_slusa() {
    ss -ltn 2>/dev/null | grep -q ":$PORT "
}

servis_pid() {
    sudo ss -ltnpH "sport = :$1" 2>/dev/null | grep -oP 'pid=\K[0-9]+' | head -1
}

track_args() {
    local out="" pid
    pid=$(agent_pid);       [ -n "$pid" ] && out="$out --track agent:$pid"
    pid=$(servis_pid 9600); [ -n "$pid" ] && out="$out --track backend:$pid"
    pid=$(servis_pid 9601); [ -n "$pid" ] && out="$out --track storage:$pid"
    pid=$(servis_pid 9602); [ -n "$pid" ] && out="$out --track storage-alt:$pid"
    echo "$out"
}

zaustavi_agenta() {
    local pid
    pid=$(agent_pid)
    [ -z "$pid" ] && ! port_slusa && return 0
    [ -n "$pid" ] && sudo kill "$pid" 2>/dev/null
    for _ in $(seq 20); do
        if [ -z "$(agent_pid)" ] && ! port_slusa; then
            return 0
        fi
        sleep 0.5
    done
    echo "  agent se ne gasi (pid ${pid:-?})"
    return 1
}

pokreni_agenta() {
    local naziv=${1:-} trag=""
    sudo -v || return 1
    if [ -n "$naziv" ]; then
        trag="$REZ/windows-$naziv.jsonl"
        sudo rm -f "$trag"
    fi
    sudo EBPF_OBSERVED_PORTS="$OPSEG" EBPF_WINDOW_TRACE="$trag" \
        setsid nohup python3 main.py \
        > /tmp/agent.log 2>&1 < /dev/null &
    for _ in $(seq 40); do
        if port_slusa; then
            sleep 3        # da prodju prva dva prozora
            return 0
        fi
        sleep 0.5
    done
    echo "  agent se nije podigao, pogledaj /tmp/agent.log"
    return 1
}

# U pozadini ceka prvi aktivan alarm i tada snimi graf.
uhvati_graf() {
    local naziv=$1
    (
        for _ in $(seq $((TRAJANJE / 2 + 5))); do
            if curl -s -m 3 "localhost:$PORT/state?ports=$OPSEG" 2>/dev/null | grep -q '"active"'; then
                curl -s -m 5 "localhost:$PORT/graph.dot?ports=$OPSEG" > "$REZ/graf-$naziv.dot" 2>/dev/null
                return 0
            fi
            sleep 2
        done
    ) &
}

snimi() {
    local naziv=$1 pid fail alarma
    pid=$(agent_pid)
    curl -s "localhost:$PORT/metrics" \
        | grep -E '^ebpf_(events_total|events_lost_total|processes |processes_seen_total|edges )|^ebpf_(alert_active|process_new_peers|process_window).*python3:(9600|9601|9602)' \
        > "$REZ/metrics-$naziv.txt"
    [ -n "$pid" ] && ps -o rss=,%cpu= -p "$pid" >> "$REZ/metrics-$naziv.txt"

    fail=$(python3 - "$REZ/run-$naziv.jsonl" <<'PY'
import json,sys
try:
    r=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
    print([x for x in r if x["kind"]=="run_end"][0]["fail"])
except Exception:
    print("?")
PY
)
    # Scenariji bez ocekivane anomalije daju referentnu sliku grafa,
    # koja se u radu poredi sa anomalnom.
    case "$naziv" in
        baseline|ramp)
            curl -s -m 5 "localhost:$PORT/graph.dot?ports=$OPSEG" \
                > "$REZ/graf-$naziv.dot" 2>/dev/null
            ;;
    esac

    alarma=$(grep -c '^ebpf_alert_active.*} 1$' "$REZ/metrics-$naziv.txt" || true)
    printf "  neuspelih zahteva: %-6s aktivnih alarma: %s\n" "$fail" "$alarma"
    if [ "$fail" != "0" ]; then
        echo "  UPOZORENJE: scenario nije validan, ponovi ga"
    fi
}

scenario() {
    local naziv=$1; shift
    treba "$naziv" || return 0
    echo
    echo "=== $naziv ==="
    if ! ./demo/start.sh check > /dev/null 2>&1; then
        echo "  lanac nije ispravan, prekidam"
        ./demo/start.sh check
        exit 1
    fi
    zaustavi_agenta || exit 1
    pokreni_agenta "$naziv" || exit 1
    uhvati_graf "$naziv"
    python3 cpu_sampler.py --duration "$TRAJANJE" --interval 5 \
        --label "$naziv" --out "$REZ/cpu-$naziv.jsonl" $(track_args) &
    local sampler=$!
    python3 demo/load_gen.py --scenario "$naziv" --duration "$TRAJANJE" \
        --rate "$STOPA" "$@" --events "$REZ/run-$naziv.jsonl" 2>/dev/null
    wait $sampler
    sleep 7                       # da se poslednji prozor zatvori
    snimi "$naziv"
}

scenario_bez_agenta() {
    local naziv=$1; shift
    treba "$naziv" || return 0
    echo
    echo "=== $naziv, bez instrumentacije ==="
    if ! ./demo/start.sh check > /dev/null 2>&1; then
        echo "  lanac nije ispravan, prekidam"
        exit 1
    fi
    zaustavi_agenta || exit 1
    python3 cpu_sampler.py --duration "$TRAJANJE" --interval 5 \
        --label "$naziv-noagent" --out "$REZ/cpu-$naziv-noagent.jsonl" \
        $(track_args) &
    local sampler=$!
    python3 demo/load_gen.py --scenario "$naziv" --duration "$TRAJANJE" \
        --rate "$STOPA" "$@" --events "$REZ/run-$naziv-noagent.jsonl" 2>/dev/null
    wait $sampler
}

echo "serija merenja, $TRAJANJE s po scenariju"
sudo -v || exit 1

echo
echo "=== podizem demo okruzenje ==="
./demo/start.sh || exit 1

SCENARIJI=(
    "baseline"
    "new-peer --warmup $((TRAJANJE / 2))"
    "burst --burst-start $((TRAJANJE / 2)) --burst-duration 10 --burst-rate 50"
    "payload --warmup $((TRAJANJE / 2)) --payload-size 100000"
    "ramp --ramp-to 10"
)

for def in "${SCENARIJI[@]}"; do
    scenario $def
done

for def in "${SCENARIJI[@]}"; do
    scenario_bez_agenta $def
done

echo
echo "=== slike grafa ==="
for f in "$REZ"/graf-*.dot; do
    [ -e "$f" ] || continue
    twopi -Tsvg "$f" > "${f%.dot}.svg" && echo "  ${f%.dot}.svg"
done

echo
echo "=== kvalitet komunikacione slike (7.4) ==="
python3 "$ALATI/graf_kvalitet.py" --results-dir "$REZ" | tee "$REZ/graf-7.4.txt"

echo
echo "=== evaluacija 7.3 ==="
pokreni_agenta > /dev/null 2>&1 || true
python3 "$ALATI/evaluacija.py" \
    "$REZ/run-baseline.jsonl" "$REZ/run-new-peer.jsonl" "$REZ/run-burst.jsonl" \
    "$REZ/run-payload.jsonl" "$REZ/run-ramp.jsonl" | tee "$REZ/evaluacija-7.3.txt"

sudo chown "$(id -u):$(id -g)" "$REZ"/windows-*.jsonl 2>/dev/null || true
gzip -f "$REZ"/windows-*.jsonl 2>/dev/null || true

echo
echo "=== osetljivost na prag (9.3) ==="
python3 "$ALATI/replay.py" --results-dir "$REZ" sweep | tee "$REZ/pragovi-9.3.txt"

echo
echo "=== adaptacija pragova (8) ==="
python3 "$ALATI/replay.py" --results-dir "$REZ" zastita | tee "$REZ/zastita-8.txt"

echo
echo "=== sirina bez zadatog opsega ==="
python3 "$ALATI/replay.py" --results-dir "$REZ" sirina | tee "$REZ/sirina.txt"

echo
echo "=== overhead (7.2) ==="
python3 "$ALATI/overhead.py" --results-dir "$REZ" | tee "$REZ/overhead-7.2.txt"

echo
echo "rezultati su u $REZ/"
