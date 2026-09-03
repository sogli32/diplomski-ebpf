# eBPF-bazirani sistem za automatsku runtime instrumentaciju

Eksperimentalna platforma koja pasivno prikuplja runtime signale iz Linux kernela,
rekonstruiše model komunikacije posmatranih procesa, izvozi metrike i detektuje
jednostavne anomalije — **bez izmene koda posmatrane aplikacije**.

Repozitorijum prati diplomski rad istog naziva; opis modela, metodologije i rezultata
merenja nalazi se u samom radu, a ovde je uputstvo za pokretanje i reprodukciju.

---

## Sadržaj

- [Zahtevi](#zahtevi)
- [Brzo pokretanje](#brzo-pokretanje)
- [Konfiguracija](#konfiguracija)
- [HTTP interfejs](#http-interfejs)
- [Metrike](#metrike)
- [Reprodukcija eksperimenata](#reprodukcija-eksperimenata)
- [Offline replay detekcije](#offline-replay-detekcije)
- [Struktura repozitorijuma](#struktura-repozitorijuma)

---

## Zahtevi

- Linux sa eBPF podrškom — razvijano i mereno na kernelu **6.8.0**
- `bcc` / `python3-bpfcc` (verzija 0.18.0)
- Python 3.10+
- `graphviz` (binarni `twopi`, za graf komunikacije)
- Docker i Docker Compose (za Prometheus, Grafanu i demo)
- root privilegije za agenta

```bash
sudo apt install python3-bpfcc graphviz
```

---

## Brzo pokretanje

**1. Observability sloj**

```bash
docker-compose up -d
```

Prometheus na `:9090`, Grafana na `:3001` (`admin` / `admin`, dashboard se učitava sam).

**2. Demo aplikacija**

Lanac je `load_gen → backend:9600 → storage:9601` uz rezervni `storage:9602`.
Na hostu:

```bash
./demo/start.sh
```

Ili u kontejnerima:

```bash
docker-compose --profile demo up -d --build
```

Obe varijante slušaju na `127.0.0.1:9600/9601/9602`. Kontejneri koriste
`network_mode: host` namerno  sa mostom bi `docker-proxy` ušao u putanju i
atribucija procesa više ne bi bila tačna.

`./demo/start.sh check` samo proverava da li je lanac ispravan, bez restarta servisa.

**3. Agent**

```bash
sudo EBPF_OBSERVED_PORTS=9600,9601,9602 python3 main.py
```

**4. Web konzola**

```
http://localhost:9500
```

Graf komunikacije, alarmi i ispis događaja uživo.

---

## Konfiguracija

| Promenljiva | Podrazumevano | Značenje |
|---|---|---|
| `EBPF_OBSERVED_PORTS` | prazno | ograničava **detekciju** na komponente koje slušaju na tim portovima; prazno znači generički observer nad celim sistemom. Model u oba slučaja posmatra sve procese. |
| `EBPF_WINDOW_TRACE` | prazno | putanja do JSONL fajla u koji se upisuje svaki zatvoren prozor; ulaz za offline replay |

Ostali parametri su konstante u kodu:

| Konstanta | Fajl | Podrazumevano |
|---|---|---|
| `WINDOW_INTERVAL_S` | `main.py` | 5 s — širina vremenskog prozora |
| `REF_WINDOWS` | `detection.py` | 8 — dužina referentnog skupa |
| `WARMUP_WINDOWS` | `detection.py` | 3 — prozori pre nego što detekcija počne |
| `INTENSITY_K`, `PATTERN_K` | `detection.py` | 3.0 — prag kao višekratnik reference |
| `MIN_EVENTS`, `MIN_BASE` | `detection.py` | 20 / 10 — donji pragovi aktivnosti |
| `PROCESS_TTL_S`, `LISTENER_TTL_S` | `model.py` | 60 s / 1800 s — istek procesa u modelu |

---

## HTTP interfejs

| Ruta | Sadržaj |
|---|---|
| `GET /` | web konzola |
| `GET /metrics` | Prometheus format |
| `GET /state` | JSON: brojači, alarmi, poslednji događaji |
| `GET /graph.svg` | graf komunikacije, renderovan |
| `GET /graph.dot` | graf u Graphviz formatu |
| `GET /events` | poslednjih 200 događaja, tekstualno |
| `POST /ack` | potvrda alarma |

Rute za graf i stanje primaju `?ports=9600,9601,9602` za ograničavanje na posmatrane
komponente.

Statička slika grafa:

```bash
curl -s "localhost:9500/graph.dot?ports=9600,9601,9602" | twopi -Tsvg > graf.svg
```

---

## Metrike

Prometheus format na `:9500/metrics`, scrape interval 5 s.

| Metrika | Opis |
|---|---|
| `ebpf_events_total` | ukupno obrađenih događaja |
| `ebpf_events_lost_total` | događaji koje je kernel odbacio |
| `ebpf_processes` / `ebpf_processes_seen_total` | trenutno praćenih / ukupno identifikovanih procesa |
| `ebpf_edges` | grana u modelu komunikacije |
| `ebpf_connections_open` | trenutno otvorenih mrežnih veza |
| `ebpf_process_events_total` | događaji po procesu i tipu |
| `ebpf_process_peers` | jedinstvenih odredišta po procesu |
| `ebpf_process_listening` | portovi na kojima proces sluša |
| `ebpf_process_window_events` / `_window_bytes` / `_new_peers` | vrednosti u poslednjem zatvorenom prozoru |
| `ebpf_edge_connections_total` / `_open` | konekcije po grani |
| `ebpf_edge_bytes_sent_total` / `_recv_total` | preneti bajtovi po grani |
| `ebpf_edge_instances` | instance procesa koje su doprinele grani |
| `ebpf_anomalies_total` | detekcije po tipu (`NEW_PEER`, `INTENSITY`, `PATTERN`) |
| `ebpf_alerts_total` | generisana upozorenja po tipu |
| `ebpf_alert_active` | alarm u statusu `active`, po tipu i komponenti |

---

## Reprodukcija eksperimenata

Cela serija od pet scenarija, sa restartom agenta pred svaki:

```bash
./merenja.sh
```

Kraća proba (30 s po scenariju) i pojedinačan scenario:

```bash
TRAJANJE=30 ./merenja.sh
./merenja.sh baseline
```

Svaki scenario se pušta **dvaput** — jednom sa agentom, jednom bez njega — jer se bez
oba prolaza overhead ne može izračunati. Puna serija traje oko 25 minuta.

Više nezavisnih serija u zasebne direktorijume:

```bash
for i in 1 2 3; do REZ=rezultati/s$i ./merenja.sh || break; done
```

### Scenariji

| | Šta radi | Očekivani signal |
|---|---|---|
| `baseline` | 2 zahteva/s, nepromenjeno | nijedan alarm |
| `new-peer` | posle 60 s prelazi na `storage:9602` | `NEW_PEER` |
| `burst` | u 60. sekundi skok na 50 zahteva/s, 10 s | `INTENSITY` |
| `payload` | posle 60 s odgovori od 100 KB, ista stopa | `PATTERN` |
| `ramp` | linearan rast 2 → 10 zahteva/s | nijedan alarm |

### Izlazni fajlovi

| Fajl | Sadržaj |
|---|---|
| `run-<scenario>.jsonl` | ground truth — trenuci prelaska faza, latencije, postignuta stopa |
| `cpu-<scenario>.jsonl` | CPU sistema i po procesu, uzorkovan na 5 s |
| `windows-<scenario>.jsonl.gz` | trag zatvorenih prozora, ulaz za offline replay |
| `metrics-<scenario>.txt` | snimak metrika, RSS i CPU agenta |
| `graf-<scenario>.dot/.svg` | graf komunikacije |
| `overhead-7.2.txt` | tabela overhead-a |
| `evaluacija-7.3.txt` | tabela detekcije |
| `graf-7.4.txt` | kvalitet komunikacione slike |
| `pragovi-9.3.txt` | osetljivost detekcije na prag |
| `zastita-8.txt` | ponašanje praga sa zaštitom reference i bez nje |
| `sirina.txt` | alarmi bez zadatog opsega posmatranja |
| `grafik-*.svg` | vremenske grafike (CPU, uparena razlika P50, događaji po prozoru) |

Varijante sa sufiksom `-noagent` su isti scenariji bez instrumentacije.

### Ponovna obrada bez novog merenja

```bash
R=rezultati/s2
python3 rezultati/overhead.py      --results-dir $R    # tabela overhead-a
python3 rezultati/graf_kvalitet.py --results-dir $R    # kvalitet komunikacione slike
python3 rezultati/grafike.py       --results-dir $R    # vremenske grafike u SVG
python3 rezultati/evaluacija.py    $R/run-*.jsonl      # Detection Rate i FPR
```

`evaluacija.py` traži živ Prometheus jer čita alarme iz njega; ostale skripte rade nad
samim zapisima, bez ijednog pokrenutog servisa.

---

## Offline replay detekcije

Agent uz `EBPF_WINDOW_TRACE` snima svaki zatvoren prozor u JSONL. Pošto se detektor hrani
**isključivo** zatvorenim prozorima, isti ulaz se može pustiti kroz istu logiku sa
drugačijim parametrima, bez ponovnog puštanja eksperimenata:

```bash
R=rezultati/s2
python3 rezultati/replay.py --results-dir $R sweep      # DR i FPR pri različitim pragovima
python3 rezultati/replay.py --results-dir $R zastita    # klizanje praga bez zaštite reference
python3 rezultati/replay.py --results-dir $R sirina     # alarmi bez zadatog opsega posmatranja
```

`replay.py` čita i `.jsonl` i `.jsonl.gz`. `AnomalyDetector` prima `intensity_k`,
`pattern_k` i `freeze_ref` kao parametre, pa se ponašanje uživo ne menja.

---



## Ograničenja

**Instrumentacija**

- Podržan je samo **IPv4**; `AF_INET6` konekcije se ne prate.
- Prate se **procesi, ne niti**.
- Atribucija primljenih bajtova u `tcp_cleanup_rbuf` oslanja se na tekući
  kontekst, koji ume da bude softirq — tada bajtovi mogu biti pripisani
  pogrešnom procesu. Isto ograničenje ima i `tcptop`.
- Servis pokrenut **pre** agenta ulazi u model tek na prvu konekciju; servis
  koji miruje ostaje nevidljiv.
- `openat` tracepoint je system-wide i pri velikom opterećenju je glavni izvor
  pritiska na perf buffer.
- U okruženjima sa prevođenjem adresa, adresa koju posmatrač vidi ne mora
  odgovarati stvarnom odredištu iz ugla aplikacije.

**Model i detekcija**

- Rezolucija detekcije jednaka je širini prozora — **5 s**.
- Imenilac `PATTERN` heuristike obuhvata sve tipove događaja, a brojilac samo
  mrežne bajtove. U izvedenim merenjima udeo nemrežnih događaja bio je nula, pa
  na rezultate nije uticao; smer moguće greške je razblaživanje odnosa, što može
  prikriti odstupanje ali ne može proizvesti lažno pozitivan nalaz.
- Relativan prag ne radi za procese sa referencom ispod `MIN_BASE`.
- Grane nemaju semantiku pojedinačnog toka — konekcije ka istom `(IP, port)`
  se agregiraju.
- Slušaoci se drže u modelu 1800 s, pa ugašen servis ostaje vidljiv do pola sata.
- Čvor koji ne sluša nosi `comm`, a to je ime **niti**, ne procesa.
- Bez zadatog opsega posmatranja, broj prijavljenih odstupanja zavisi od toga
  šta se još vrti na mašini, a ne od posmatrane aplikacije.


**Implementacija**

- BCC drži clang i LLVM u memoriji, što je najveći deo od ~193 MB RSS-a.
  Sa `libbpf` i CO-RE bilo bi red veličine manje.
- Nema automatizovanih testova; provera je rađena merenjem
  (`provera.py`, `demo/start.sh check`, 15 uparenih prolazaka).

---

## Struktura repozitorijuma

| Fajl | Uloga |
|---|---|
| `ebpf_collector.c` | eBPF programi, prikupljanje sirovih događaja |
| `collector.py` | učitavanje i kačenje proba, čitanje perf buffera |
| `events.py` | tipovi događaja i normalizovana struktura `Event` |
| `model.py` | `ProcessInstance`, `Endpoint`, `CommunicationEdge`, `ObservationWindow` |
| `detection.py` | tri heuristike, alerting, adaptacija pragova |
| `window_trace.py` | zapis zatvorenih prozora, za offline replay |
| `metrics.py` | izvoz u Prometheus formatu |
| `graph.py` | graf komunikacije u Graphviz DOT formatu |
| `server.py`, `ui.html` | HTTP sloj i web konzola |
| `main.py` | povezivanje svega, petlja vremenskih prozora |
| `cpu_sampler.py` | uzorkovanje CPU-a i memorije tokom merenja |
| `merenja.sh` | automatizovana serija svih pet scenarija |
| `demo/` | backend, storage i generator opterećenja |
| `rezultati/` | skripte za obradu i zapisi izvedenih serija |
| `prometheus/`, `grafana/` | konfiguracija observability sloja |

---

