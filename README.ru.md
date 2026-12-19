# `pg_hqsphere` и HQ-Sphere

**[English](README.md)** | **Русский**

[![License: AGPL v3 / Commercial](https://img.shields.io/badge/license-AGPL--3.0%20%7C%20Commercial-blue.svg)](COMMERCIAL_LICENSE.md)
[![PostgreSQL 14-18](https://img.shields.io/badge/PostgreSQL-14%E2%80%9318-336791.svg)](pg_hqsphere/README.md)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](Cargo.toml)

**`pg_hqsphere`** помогает находить похожие тексты, изображения, кадры видео и аудиофрагменты прямо в PostgreSQL 14–18. Храните 64‑битные отпечатки в столбце `bigint` и задавайте в SQL, сколько битов могут отличаться. Отдельный поисковый сервис не нужен.

Выберите алгоритм, который отражает сходство ваших данных. Например, для текстов подходит SimHash, для изображений и видеокадров — перцептивный хеш. Для аудио подготовьте совместимые 64‑битные отпечатки фрагментов. Сравнивайте отпечатки одного типа, полученные с одинаковыми настройками. [Попробуйте изменить радиус поиска в браузере](https://anycrude.github.io/pg_hqsphere/).

Ядро HQ-Sphere на Rust также вычисляет структурные отпечатки размером 56 байт и находит необычные участки файлов и потоков. Для работы без базы есть CLI `hqs`, крейты Rust и [интерфейс C](include/hq_sphere.h).

1. **Поиск.** GIN отбирает кандидатов. Для точного результата по сохранённым ключам оставляйте в запросе `hq_hamming`. Планировщик оценивает число кандидатов по статистической модели. Близость ключей сама по себе не гарантирует сходства изображений или документов.
2. **Сравнение.** Четыре координаты проекции слова лежат в единичном шаре. `HQS1` объединяет девять гармонических коэффициентов и кватернион. При некоторых изменениях байтов и перестановках блоков отпечаток сохраняется. Для проверки идентичности нужен криптографический хеш.
3. **Анализ.** `hq_scan` строит сводку по перекрывающимся сегментам. `hq_scan_media` проверяет хвосты медиафайлов и статистику младших битов поддерживаемых форматов. Сжатие и шифрование могут выглядеть одинаково. Каждый сигнал требует проверки.

**Версия 0.2.1.** Расширение PostgreSQL собирается из исходников. Архивы на [странице релизов](https://github.com/ANYCRUDE/pg_hqsphere/releases) содержат утилиту `hqs`. В расширении PostgreSQL `0.2.1` появилась функция `hq_mih_probes_tight`. Прежняя функция сохранена. См. [порядок обновления](pg_hqsphere/README.md) и [пример подготовленного запроса](pg_hqsphere/sql/prepare_radius.sql).

## Запуск в PostgreSQL

Выполняйте команды из корня репозитория. Одноразовый Docker-контейнер использует режим доверия внутри изолированной среды. Оставьте сеть выключенной. Когда PostgreSQL запустится, выполните во втором терминале `docker exec -it hqs-demo psql -U postgres`. Завершить пример можно командой `docker stop hqs-demo`.

```bash
docker build -f pg_hqsphere/Dockerfile -t pg_hqsphere:pg16 .
docker run --rm --network none -e POSTGRES_HOST_AUTH_METHOD=trust --name hqs-demo pg_hqsphere:pg16
```

Для сборки через PGXS нужны Rust 1.88+, компилятор C, заголовки целевой версии сервера и её `pg_config`. Последняя команда устанавливает файлы расширения в выбранную установку PostgreSQL. Собирайте каждую основную версию в отдельном чистом каталоге.

```bash
pg_config --version
cargo build --locked --release -p hq-ffi
make -C pg_hqsphere PG_CONFIG="$(command -v pg_config)" PG_CFLAGS=-Werror
make -C pg_hqsphere PG_CONFIG="$(command -v pg_config)" install
```

Запустите SQL в новом тестовом сеансе. Поиск вернёт `(1, 0)` и `(2, 1)`. Последнее выражение даст ноль для полностью инвертированных слов. Для четырёх строк планировщик может предпочесть чтение всей таблицы.

```sql
CREATE EXTENSION IF NOT EXISTS pg_hqsphere;
CREATE TEMP TABLE media_hashes (id integer PRIMARY KEY, hash bigint NOT NULL);
INSERT INTO media_hashes VALUES (1, 0), (2, 1), (3, 3), (4, -1);
CREATE INDEX media_mih ON media_hashes USING gin (hq_mih_tokens(hash) hq_mih_gin_ops);

SELECT id, hq_hamming(hash, 0) AS dist
FROM media_hashes
WHERE hq_mih_tokens(hash) &? hq_mih_probes(0, 1)
  AND hq_hamming(hash, 0) <= 1
ORDER BY dist, id;

SELECT * FROM hq_scan(convert_to('hello', 'UTF8'));
SELECT * FROM hq_scan_media(decode('ffd8ffd9', 'hex'));
SELECT hq_d_inv(hq_fingerprint(decode('0000000000000000', 'hex')),
                hq_fingerprint(decode('ffffffffffffffff', 'hex'))) AS d_inv;
```

Предикат MIH применим только для `k = 0..15`. При большем радиусе используйте только `WHERE hq_hamming(hash, query_key) <= k`. Для частых ключей и подготовленных запросов сравните оба плана при одном радиусе. См. [выбор запроса](pg_hqsphere/README.md) и [фактические планы](pg_hqsphere/BENCHMARKS_RAW.md).

## Пример работы с CLI

Нужны Rust 1.88+ и совместимая с POSIX оболочка. Команды создают временный каталог и печатают его путь. Перед импортом в базу просмотрите полученный SQL.

```bash
cargo build --locked --release -p hqs-cli -p hq-ffi
hqs=./target/release/hqs
demo=$(mktemp -d)
mkdir "$demo/files"
printf 'quaternion projection\n' > "$demo/files/notes.txt"
"$hqs" fingerprint "$demo/files/notes.txt"
"$hqs" scan --summary "$demo/files/notes.txt"
"$hqs" index "$demo/files" --out "$demo/code.hqs"
"$hqs" search "$demo/code.hqs" "quaternion projection" --max-k 0
"$hqs" snapshot "$demo/files" --out "$demo/one.hqsnap" --json
"$hqs" audit "$demo/one.hqsnap" --sarif --strict > "$demo/audit.sarif"
printf 'second line\n' >> "$demo/files/notes.txt"
"$hqs" snapshot "$demo/files" --out "$demo/two.hqsnap"
"$hqs" diff "$demo/one.hqsnap" "$demo/two.hqsnap" --json --strict
"$hqs" watch "$demo/files/notes.txt" --out "$demo/input.hqlog" --jsonl
"$hqs" export "$demo/one.hqsnap" --format sql > "$demo/snapshot.sql"
"$hqs" export "$demo/input.hqlog" --format jsonl > "$demo/log.jsonl"
printf '%s\n' "$demo"
```

### Как читать результаты

- `audit` и `snapshot` различают проверенные файлы и пропуски по размеру. Лимит по умолчанию равен 64 МиБ на файл. Поле `complete` относится к записям снимка. Исключения обхода, например `.git`, `target`, `node_modules` и символьные ссылки, в счётчики не входят. Ошибка чтения прерывает команду.
- `snapshot` создаёт `HQSNAP02`. Для старых программ добавьте `--legacy`. В `diff --json` проверяйте `integrity_mode` и `structural_match_count`. JSONL включает доступные SHA-256. SQL сохраняет прежние столбцы. Для отдельной таблицы с хешами укажите `--format sql-sha256`.
- Код 0 означает успех, 1 — ошибку аргументов, ввода-вывода или формата, 2 — срабатывание `--strict`. Для `audit` это уровень High, для `diff` — новый сигнал High, для `watch` — всплеск шума или вложенная аномалия. Один лишь пропуск по размеру не даёт код 2.
- При фиксированном окне `hqs scan --summary` и `HQStreamAnalyzer::scan_with_segments` используют ограниченную дополнительную память. Полный отчёт хранит сегменты. Доля шума учитывает длины сегментов вместе с перекрытиями. Для `hqs watch` нужен один писатель на журнал. Чтение допускает неполную последнюю запись, дозапись в такой журнал запрещена.
- `hqs index` извлекает поддерживаемый текст из файлов до 25 МиБ. `search --max-k` принимает 0–64, с 16 используется прямой перебор ключей. При изменении или исчезновении исходного фрагмента превью может быть скрыто. Совпадение SimHash не доказывает равенство текста.
- Для эталонной сериализации используйте `HQEngine::process_bytes` или `process_reader`. Параллельные вычисления могут округляться иначе. При инверсии всех битов каждого полного слова `d_inv` сохраняется с точностью округления. Короткий хвост дополняется нулями уже после инверсии. Для JPEG и WebP с потерями доступна только проверка хвоста контейнера.

## Как читать локальные измерения

Для обычного текста hqs search сверяет границы фрагмента и SimHash по прочитанному префиксу. Если дальше встречается NUL или неверный UTF-8, раннее превью может быть видно, хотя повторная индексация исключит файл. Устаревшее попадание может сохранить смещение без превью.

Даже при замене A → D отпечаток HQS1 (56 байт) может совпасть. Для двух HQSNAP02 счётчик unchanged_count требует также совпадения SHA-256. Для двух HQSNAP01 он учитывает структуру, для разных версий равен нулю. Отдельно смотрите byte_verified_unchanged_count и unanalyzed_count. Только новые сигналы High дают код 2 в diff --strict. CRC32 выявляет случайные повреждения. Прежде чем доверять сохранённым хешам, проверьте источник снимков.

Сравнивайте одинаковые ключ, радиус и упорядоченную выдачу на одном сервере. Разделяйте планирование и исполнение. При равномерных ключах GIN может сократить число проверок. На частом ключе прямой проход может выиграть даже при k = 7. Запуск работников зависит от плана и настроек. Полнота относится к сохранённым 64-битным ключам, исправному индексу и финальной проверке расстояния Хэмминга. Возможны коллизии хешей.

В bench_vs_shannon гистограмма на 256 значений строится заново для окна 256 байт с шагом 128 при H ≥ 6,8. Скорость указана в МиБ/с. Доля окон и доля длины сегментов имеют разный смысл. Вставка 256 байт ASCII в 8 МиБ воспроизводимого шума на 128 смещениях дала 128 пересечений, 118 полных охватов и одно точное совпадение границ.

Пять семейств, шесть вариантов. Проверяем хвост и младшие биты у PNG (каналы после приведения к 8 битам, включая сокращение с 16), несжатого BMP (8/24/32 бита), WAV PCM (8/16 бит, 1–8 каналов) и WebP VP8L. У JPEG и WebP VP8 проверяем только хвост. Пределы декодирования в 16 777 216 пикселей и анализа в 2 000 000 отсчётов на канал не ограничивают общую память процесса.

Для восьми синтетических RGB-источников в PNG, BMP и VP8L тест с фиксированными seed дал 0/24, 9/24 и 24/24 сигналов при случайной замене 0%, 10% и 30% младших битов. Кодировки одного изображения связаны. Частота ошибок на реальных фото неизвестна.

`cargo test --locked -p hq-stego --test stego_tests seeded_synthetic_rgb_detection_matrix -- --exact --nocapture`

`cargo run --locked --release --example bench_vs_shannon`

## Структура репозитория (модульный 5-крейтовый Cargo Workspace)

```text
pg_hqsphere/          # Нативное расширение PostgreSQL (PGXS C-шлюз, оператор &?, Dockerfile, META.json, сырые EXPLAIN)
include/              # Автономный заголовок C ABI (hq_sphere.h)
crates/
├── hq-core/          # Чистое математическое ядро (1 зависимость: rayon) — 56 Б HQS1, сводки потоков, MIH/LSH (64-bit keys), SimHash
├── hq-stego/         # Пять семейств, шесть вариантов. Для JPEG и WebP VP8 проверяется только хвост.
├── hq-artifact/      # Портативные форматы .hqsnap и .hqlog, аудит (JSON/SARIF 2.1.0), алгебраический diff, SQL-экспорт, HQS3
├── hq-ffi/           # Статическая библиотека C ABI (libhq_sphere.a) с буферами вызывающего кода
└── hqs-cli/          # Автономный CLI-бинарник (`hqs`)
```

### Экосистема ANYCRUDE HQ-Sphere
- **[`ANYCRUDE/pg_hqsphere`](https://github.com/ANYCRUDE/pg_hqsphere)** — Исходники PostgreSQL и Rust.
- **[`ANYCRUDE/hqs-audit-action`](https://github.com/ANYCRUDE/hqs-audit-action)** — Action создаёт локальный файл SARIF 2.1.0. Загрузка требует отдельного шага и прав. Перед отправкой проверьте пути, позиции и тексты правил. SHA-256 из того же релиза проверяет архив и не подтверждает независимо его автора. Версия Action и тег CLI выбираются отдельно. Для Linux arm64 версия CLI по умолчанию — v0.2.1, для остальных платформ — v0.2.0. Для установки нужен опубликованный архив.
- **[`ANYCRUDE/hq-inspector`](https://github.com/ANYCRUDE/hq-inspector)** — Inspector разбирает файлы в браузере. Страница запрашивает внешние шрифты. При отправке отчётов можно раскрыть имена файлов, размеры, отпечатки и сведения о сигналах.

Подробная математика, замеры и дорожная карта: [HQ_SPHERE_SPEC.md](HQ_SPHERE_SPEC.md), [RESEARCH_LOG.md](RESEARCH_LOG.md), [ROADMAP.md](ROADMAP.md).

---

## Единое двойное лицензирование (Open Source и Коммерческая лицензия)

И расширение **`pg_hqsphere`**, и ядро **`HQ-Sphere Core`** защищены **единой двойной лицензией**:

1. **Open Source — GNU AGPL v3.0 ([LICENSE](LICENSE)):** бесплатно для open-source проектов, исследований и сервисов с открытым исходным кодом под AGPL-3.0. Так как и ядро, и расширение выходят под AGPL-3.0, нельзя взять `HQ-Sphere Core` и обернуть его в свой закрытый плагин для БД или закрытый SaaS без коммерческой лицензии.
2. **Коммерческая лицензия ([COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)):** два понятных тарифа для закрытого продакшена:
   - **`pg_hqsphere` Production Server License** — запуск расширения в закрытых кластерах PostgreSQL без раскрытия кода.
   - **`HQ-Sphere Core` OEM / SDK License** — встраивание движка (Rust / C ABI / CLI) в проприетарные DLP, EDR, SIEM-системы и другие БД.

Перед распространением сверьте лицензии зависимостей с `Cargo.lock`. У трёх транзитивных пакетов в выражении лицензии присутствует `Unicode-3.0`.

---

## Участие в разработке

Будем рады контрибьюторам (упаковка под PostgreSQL, бенчмарки, биндинги для DuckDB/SQLite/Python/Go). Перед отправкой Pull Request ознакомьтесь с [CONTRIBUTING.md](CONTRIBUTING.md) и [Соглашением контрибьютора (CLA.md)](CLA.md).
