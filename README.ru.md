# `pg_hqsphere` и HQ-Sphere

**[English](README.md)** | **Русский**

[![License: AGPL v3 / Commercial](https://img.shields.io/badge/license-AGPL--3.0%20%7C%20Commercial-blue.svg)](COMMERCIAL_LICENSE.md)
[![PostgreSQL 14-18](https://img.shields.io/badge/PostgreSQL-14%E2%80%9318-336791.svg)](pg_hqsphere/README.md)
[![Rust 2021](https://img.shields.io/badge/rust-2021%2B-orange.svg)](Cargo.toml)

> **Почему `pg_hqsphere`?** **`pg_`** (PostgreSQL 14–18) + **`hq`** (Harmonic Quaternion\*) + **`sphere`** (4D-сфера бинарных данных).  
> *\* Гармонический кватернион (англ. Harmonic Quaternion) — сферические гармоники (E0, E1, E2) + 4D-кватернион порядка блоков.*

**`pg_hqsphere`** — нативное **расширение для PostgreSQL** на базе высокоскоростного Rust/C-движка **HQ-Sphere**, которое переносит три редкие возможности прямо внутрь SQL — **без отдельных поисковых кластеров**, с **полной поддержкой ACID/MVCC/WAL** и **математической гарантией 0% пропусков**:

1. **Точный Hamming / Perceptual-Hash (`pHash`/`dHash`) / SimHash индекс (0% False Negatives)** — транзакционный PostgreSQL **GIN**-индекс с кастомным классом операторов **`hq_mih_gin_ops`** (`&?`) и точным C-оценщиком селективности `RESTRICT`. **До 321× быстрее `Seq Scan`** на 1 000 000 строк (`0.12–0.17 мс` при `k = 3`, `1.46 мс` при `k = 7`, автоматический выбор `Bitmap Index Scan` на `k = 0..11`).
2. **56-байтный структурный и кватернионный фингерпринтинг (`7.07 ГБ/с` в ядре)** — `hq_fingerprint(bytea)`, XOR-инвариантная метрика `hq_d_inv` и детектор перестановки блоков `hq_delta_theta` прямо в SQL.
3. **Потоковый рентген энтропии и мультиформатный LSB-стегоанализ (`hq_scan` + `hq_scan_media`)** — `hq_scan(bytea)` находит скрытые вставки внутри зашифрованных/сжатых блобов без ложных тревог на многоязычном UTF-8/UTF-16, JSON и hex (**в 4.3× быстрее** энтропии Шеннона), а `hq_scan_media(bytea)` выполняет **RS-стегоанализ + хи-квадрат + проверку хвостов EOF** для **PNG, lossless WebP (`VP8L`), BMP, WAV (PCM-аудио) и JPEG**.

> **Автономное ядро в комплекте:** в этом же репозитории поставляется базовый движок **HQ-Sphere Core** (`libhq_sphere.a` + C ABI [`include/hq_sphere.h`](include/hq_sphere.h), Rust-библиотека и автономная CLI-утилита `hqs`) для использования в Rust, C/C++, Go, Python, DuckDB или локального анализа файлов.

---

## Быстрый старт за 60 секунд (`pg_hqsphere` для PostgreSQL)

### Вариант A: Docker (PostgreSQL 16 с предустановленным `pg_hqsphere`)
```bash
docker build -f pg_hqsphere/Dockerfile -t pg_hqsphere:pg16 .
docker run --rm -e POSTGRES_PASSWORD=postgres -p 5432:5432 pg_hqsphere:pg16
```

### Вариант B: Сборка из исходников (PGXS, PostgreSQL 14–18 на macOS / Linux)
```bash
cargo build --release -p hq-ffi
make -C pg_hqsphere
make -C pg_hqsphere install
```

### Примеры в SQL
```sql
CREATE EXTENSION pg_hqsphere;

-- 1. Точный 0% FN индекс для pHash / SimHash / Hamming (транзакционный GIN)
CREATE TABLE media_hashes (id bigserial PRIMARY KEY, hash bigint NOT NULL);
CREATE INDEX idx_media_mih
    ON media_hashes USING gin (hq_mih_tokens(hash) hq_mih_gin_ops);

SELECT id, hq_hamming(hash, 1234567890123456789) AS dist
FROM media_hashes
WHERE hq_mih_tokens(hash) &? hq_mih_probes(1234567890123456789, 7)
  AND hq_hamming(hash, 1234567890123456789) <= 7
ORDER BY dist;

-- 2. Поиск скрытых вставок (стеганографии) в блобах и медиафайлах прямо в базе
SELECT id, (s).*
FROM uploads, LATERAL hq_scan(payload) AS s
WHERE s.anomaly_count > 0;

SELECT id, (m).*
FROM media_uploads, LATERAL hq_scan_media(payload) AS m
WHERE m.lsb_suspicious OR m.trailing_bytes >= 16;

-- 3. Сравнение двух бинарников в SQL (XOR-инвариантность + угол перестановки блоков)
SELECT hq_d_inv(hq_fingerprint(blob_a), hq_fingerprint(blob_b))       AS d_inv,
       hq_delta_theta(hq_fingerprint(blob_a), hq_fingerprint(blob_b)) AS deg;
```

Полная документация SQL, сырые планы `EXPLAIN (ANALYZE, BUFFERS)` (1 млн равномерных + кластеризованных хэшей) и регрессионные тесты: **[`pg_hqsphere/README.md`](pg_hqsphere/README.md)** · **[`pg_hqsphere/BENCHMARKS_RAW.md`](pg_hqsphere/BENCHMARKS_RAW.md)** · **[`pg_hqsphere/sql/test_pg_hqsphere.sql`](pg_hqsphere/sql/test_pg_hqsphere.sql)**.

---

## Реальные замеры (Apple M1 Pro, 10 ядер)

Все бенчмарки воспроизводятся напрямую из репозитория (`pg_hqsphere/sql/` и `examples/`).

### 1. Живой PostgreSQL 14.20 — `pg_hqsphere` на `1 000 016` равномерных 64-битных хэшах
Таблица: `42 МБ` · GIN MIH-индекс (`hq_mih_gin_ops`): **`37 МБ`** (меньше самой таблицы, сборка `3.11 с`) · **Без подсказок планировщику** (`enable_seqscan = on`):

| Запрос | План (авто) | Оценка / Факт | Отсечено | Буферы | Время | Ускорение | Пропуски (FN) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: |
| База (`hq_hamming <= 7`) | `Seq Scan` | `— / 1 000 016` | `0.00%` | `5 406` | `38.855 мс` | `1.0×` | `0%` |
| **`&?` GIN MIH (`k = 3`, 4 пробы)** | `Bitmap Index Scan` | `61` / **`76`** | **`99.992%`** | **`85`** | **`0.12–0.17 мс`** | **`230–321×`** | **`0%`** |
| **`&?` GIN MIH (`k = 7`, 68 проб)** | `Bitmap Index Scan` | `1 037` / **`1 009`** | **`99.90%`** | **`1 119`** | **`1.461 мс`** | **`26.6×`** | **`0%`** |
| **`&?` GIN MIH (`k = 11`, 548 проб)** | `Bitmap Index Scan` | `8 327` / **`8 103`** | **`99.19%`** | `5 822` | **`24.277 мс`** | **`1.6×`** | **`0%`** |
| **`&?` Prepared Generic (`$1, 11`)** | `Bitmap Index Scan` | `8 327` / **`8 103`** | **`99.19%`** | `5 822` | **`24.724 мс`** | **`1.6×`** | **`0%`** |

### 2. Ядро — параллельный 56-байтный фингерпринтинг (`bench_throughput`, 256 МиБ RAM)
```bash
RUSTFLAGS="-C target-cpu=native" cargo run --release --example bench_throughput
```
- Последовательный `HQEngine`: `0.39 ГБ/с` · Параллельный `rayon` (чанки 512 КБ): **`7.07 ГБ/с`** (**ускорение 18.3×**, побитовое совпадение гармоник и кватерниона).

### 3. Ядро — потоковый рентген vs 256-корзинная энтропия Шеннона (`bench_vs_shannon`)
```bash
RUSTFLAGS="-C target-cpu=native" cargo run --release --example bench_vs_shannon
```

| Нагрузка | HQ-Sphere Stream (`O(1)` RAM) | Энтропия Шеннона (`H >= 6.8`, 256 корзин) | Ускорение |
| :--- | :--- | :--- | ---: |
| Чистый шум (8 MiB) | **390.1 MB/s** (`100.0%` шума, **`anom = 0`**) | 90.5 MB/s (`100.0%` шума) | **4.31×** |
| Стеганография 256 Б ASCII в 8 MiB шума | **402.6 MB/s** (`100.0%` шума, **`anom = 1`**, точный диапазон) | 91.9 MB/s (`100.0%` шума, `non = 3`) | **4.38×** |
| UTF-8 кириллица (2 MiB) | **353.6 MB/s** (`0.0%` шума, `anom = 0`) | 257.3 MB/s (`0.0%` шума) | **1.37×** |
| `Cargo.lock` + SHA-256 hex (2 MiB) | **367.7 MB/s** (`0.0%` шума, `anom = 0`) | 357.5 MB/s (`0.0%` шума) | **1.03×** |

### 4. Ядро — локальный in-memory поиск по Хэммингу (`bench_lsh` и `bench_mih`, 1 млн ключей `u64`)
- `SphericalLSHIndex` (`k = 1`): ускорение **18.8×** (**0% FN**)
- Плоский CSR `MultiIndexHamming` (1 млн ключей): **20.09×** при `k = 8`, **6.45×** при `k = 12`, **2.33×** при `k = 15` (**0% FN**)
- Компактный формат `HQS3` на `~/Code` (45 597 файлов / 1.93 млн чанков): **`35 МБ`** на диске, загрузка **58.7 мс**, поиск **2.20 мс**.

### 5. Живой тест мультиформатного автодетектора стеганографии (`hq_scan_media` / `hqs scan --media`)
Автоопределяет **PNG**, **WebP** (lossless `VP8L` и lossy `VP8`), **BMP**, **WAV (8/16-bit PCM)** и **JPEG** по сигнатуре (защита от OOM `16 МП`). Проверено на реальных фото macOS (`Big Sur Coastline` 356×356, `Big Sur Mountains`), системном аудио (`Funk.aiff` → 16-bit WAV) и плоском UI-скриншоте (`1024×241` PNG):

| Реальный тестовый файл | Внедрённая нагрузка | Измерено `RS est` | `Trailing` | Вердикт (`hq_scan_media`) |
| :--- | :--- | ---: | ---: | :--- |
| Чистое фото (`PNG` / `WebP VP8L` / `BMP`) | `0%` (чистое) | **`0.42%`** | `0 Б` | Чисто (`0` FP) |
| Чистый 16-bit WAV (`Funk.aiff`) | `0%` (чистое) | **`0.18%`** | `0 Б` | Чисто (`0` FP) |
| Чистый плоский UI-скриншот (`1024×241`) | `0%` (`flat=true`) | **`0.00%`** | `0 Б` | Чисто (`0` FP) |
| Реальное фото PNG · `10%` послед. LSB | `10%` последоват. | **`16.58%`** (`Chi² 0.989`) | `0 Б` | **ПОЙМАЛ** (`lsb_suspicious`) |
| Реальное фото PNG · `20%` / `40%` случ. LSB | `20%` / `40%` разброс. | **`20.41%` / `41.02%`** | `0 Б` | **ПОЙМАЛ** (`lsb_suspicious`) |
| Реальное фото WebP (`VP8L`) · `30%` LSB | `30%` разбросанный | **`30.89%`** | `0 Б` | **ПОЙМАЛ** (`lsb_suspicious`) |
| Реальное фото BMP · `30%` LSB | `30%` разбросанный | **`30.08%`** | `0 Б` | **ПОЙМАЛ** (`lsb_suspicious`) |
| Реальный 16-bit WAV · `30%` LSB | `30%` (RS 2-го порядка) | **`26.90%`** | `0 Б` | **ПОЙМАЛ** (`lsb_suspicious`) |
| Плоский UI-скриншот · `30%` LSB | `30%` (`flat→false`) | **`30.10%`** | `0 Б` | **ПОЙМАЛ** (`lsb_suspicious`) |
| Хвост EOF (`PNG` / `WebP` / `JPEG` / `WAV`) | `+537 Б` ZIP за концом | `0.18%–0.42%` | **`537 Б`** | **ПОЙМАЛ** (`trailing_bytes`) |

> **Честная граница:** при `10%` случайного разбросанного LSB оценка `rs_payload_est` точно показывает `10.37%`, но штатный флаг `lsb_suspicious` срабатывает с `12%` ради защиты от ложных тревог на шумных фото (в SQL можно задать свой порог напрямую через `rs_payload_est > 0.08`). Lossy-форматы `JPEG` / `VP8` проверяются на хвосты EOF (`lsb_applicable = false`).

---

## Автономное ядро HQ-Sphere Core (CLI, Rust и C ABI)

HQ-Sphere проецирует каждое 64-битное слово (`u64`) в 4D единичный шар за **4 аппаратных инструкции `POPCNT`** без ветвлений и извлекает два взаимодополняющих алгебраических инварианта: энергии сферических гармоник `(E0, E1, E2)` (инвариантны к побитовой инверсии `XOR 0xFF` и перестановке блоков) и некоммутативный единичный кватернион `Q` (ловит перестановку даже 2 соседних 8-байтных слов внутри 100 МиБ шума, оставаясь инвариантным к нулевому паддингу).

```bash
cargo build --release

# 56-байтный структурный и кватернионный отпечаток + сравнение бинарников
./target/release/hqs fingerprint --parallel binary.bin
./target/release/hqs compare --parallel build_a.bin build_b.bin

# Потоковый рентген энтропии O(1) и мультиформатный LSB/EOF стегоанализ медиа
./target/release/hqs scan firmware_or_archive.bin
./target/release/hqs scan --media suspicious_photo.webp

# Портативные снимки папок .hqsnap, аудит (JSON / SARIF 2.1.0), алгебраический diff и экспорт SQL в Postgres
./target/release/hqs snapshot ./repo --out v1.hqsnap
./target/release/hqs audit ./repo --sarif --strict > hqs.sarif
./target/release/hqs diff v1.hqsnap v2.hqsnap --strict
./target/release/hqs export v1.hqsnap --format sql | psql -d postgres

# Потоковый мониторинг трафика/логов -> append-only .hqlog (96 Б/окно, CRC32 на каждую запись)
cat stream.bin | ./target/release/hqs watch --out traffic.hqlog --alerts-only --strict
./target/release/hqs export traffic.hqlog --format sql | psql -d postgres

# Компактный индекс HQS3 SimHash CSR-MIH (.docx, .pdf, .rtf, .md, код)
./target/release/hqs index ~/Projects --out projects.hqs
./target/release/hqs search projects.hqs "quaternion projection" --max-k 15 --ext rs
./target/release/hqs cache status
```

Встраивание в C/C++, Go, Python, DuckDB и SQLite доступно напрямую через [`include/hq_sphere.h`](include/hq_sphere.h) и `target/release/libhq_sphere.a`.

---

## Структура репозитория (модульный 5-крейтовый Cargo Workspace)

```text
pg_hqsphere/          # Нативное расширение PostgreSQL (PGXS C-шлюз, оператор &?, Dockerfile, META.json, сырые EXPLAIN)
include/              # Автономный заголовок C ABI (hq_sphere.h)
crates/
├── hq-core/          # Чистое математическое ядро (1 зависимость: rayon) — 56 Б HQS1, O(1) X-Ray, 0% FN MIH/LSH, SimHash
├── hq-stego/         # Pure-Rust стегоанализ 6 медиаформатов (PNG, WebP, BMP, WAV, JPEG: LSB + хвосты EOF)
├── hq-artifact/      # Портативные форматы .hqsnap и .hqlog, аудит (JSON/SARIF 2.1.0), алгебраический diff, SQL-экспорт, HQS3
├── hq-ffi/           # Слой extern "C" (libhq_sphere.a) без аллокаций — питает pg_hqsphere и внешние биндинги
└── hqs-cli/          # Автономный CLI-бинарник (`hqs`)
```

### Экосистема ANYCRUDE HQ-Sphere
- **[`ANYCRUDE/pg_hqsphere`](https://github.com/ANYCRUDE/pg_hqsphere)** — флагманское расширение PostgreSQL 14–18, 5-крейтовый Rust/C Workspace и готовые релизные бинарники `hqs` ([лендинг](https://anycrude.github.io/pg_hqsphere/)).
- **[`ANYCRUDE/hqs-audit-action`](https://github.com/ANYCRUDE/hqs-audit-action)** — готовый GitHub Action (`@v1`) для аудита PR и артефактов на стеганографию/подмену с проверкой SHA-256 и выгрузкой SARIF 2.1.0 (~4 с в CI).
- **[`ANYCRUDE/hq-inspector`](https://github.com/ANYCRUDE/hq-inspector)** — клиентский веб-инспектор (zero-backend, 100% локально в браузере) для `.hqsnap`, алгебраического diff `v1 → v2` и таймлайнов `.hqlog` ([открыть приложение](https://anycrude.github.io/hq-inspector/)).

Подробная математика, замеры и дорожная карта: [HQ_SPHERE_SPEC.md](HQ_SPHERE_SPEC.md), [RESEARCH_LOG.md](RESEARCH_LOG.md), [ROADMAP.md](ROADMAP.md).

---

## Единое двойное лицензирование (Open Source и Коммерческая лицензия)

И расширение **`pg_hqsphere`**, и ядро **`HQ-Sphere Core`** защищены **единой двойной лицензией**:

1. **Open Source — GNU AGPL v3.0 ([LICENSE](LICENSE)):** бесплатно для open-source проектов, исследований и сервисов с открытым исходным кодом под AGPL-3.0. Так как и ядро, и расширение выходят под AGPL-3.0, нельзя взять `HQ-Sphere Core` и обернуть его в свой закрытый плагин для БД или закрытый SaaS без коммерческой лицензии.
2. **Коммерческая лицензия ([COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)):** два понятных тарифа для закрытого продакшена:
   - **`pg_hqsphere` Production Server License** — запуск расширения в закрытых кластерах PostgreSQL без раскрытия кода.
   - **`HQ-Sphere Core` OEM / SDK License** — встраивание движка (Rust / C ABI / CLI) в проприетарные DLP, EDR, SIEM-системы и другие БД.

Все сторонние зависимости в `Cargo.toml` имеют пермиссивные лицензии (`MIT` / `Apache-2.0`).

---

## Участие в разработке

Будем рады контрибьюторам (упаковка под PostgreSQL, бенчмарки, биндинги для DuckDB/SQLite/Python/Go). Перед отправкой Pull Request ознакомьтесь с [CONTRIBUTING.md](CONTRIBUTING.md) и [Соглашением контрибьютора (CLA.md)](CLA.md).
