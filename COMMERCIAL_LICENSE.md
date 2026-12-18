# Commercial Licensing / Коммерческое лицензирование

Both the **PostgreSQL extension (`pg_hqsphere`)** and the underlying **HQ-Sphere Core engine** (Rust crate, C ABI `libhq_sphere.a`, and CLI `hqs`) are governed by **one unified dual-license**:

1. **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](LICENSE).
2. **HQ-Sphere Commercial License** — for organizations deploying `pg_hqsphere` or embedding `HQ-Sphere Core` in closed-source production systems without AGPL-3.0 copyleft obligations.

> **Unified Protection:** Because both `HQ-Sphere Core` and `pg_hqsphere` are licensed under AGPL-3.0, building a proprietary wrapper or custom database extension on top of `HQ-Sphere Core` is a derivative work and requires a Commercial License (you cannot bypass `pg_hqsphere` licensing by re-wrapping the core engine).

---

## Commercial License Tiers

### 1. `pg_hqsphere` Production Server License
Designed for SaaS companies, marketplaces, media platforms, fraud/trust-and-safety teams, and enterprises running `pg_hqsphere` in closed-source PostgreSQL backends.
- Deploy `pg_hqsphere` on commercial PostgreSQL clusters (self-hosted, Kubernetes, Docker, or private cloud) without AGPL-3.0 source-disclosure requirements.
- Includes access to `hq_mih_gin_ops` for candidate selection with estimated selectivity, final Hamming verification on stored 64-bit keys, 56-byte structural fingerprinting and heuristic media analysis via `hq_scan`.
- Optional enterprise SLA, PostgreSQL major-version packaging (`.deb`/`.rpm`/Docker), and priority engineering support.

### 2. `HQ-Sphere Core` OEM / SDK License
Designed for security vendors, storage/database builders, and engineering teams embedding the standalone HQ-Sphere engine (`Rust` crate, `include/hq_sphere.h` C ABI, or `hqs` binary) into proprietary products.
- Embed `HQ-Sphere Core` into closed-source **DLP, EDR, SIEM, malware triage, firmware analysis, backup/deduplication appliances, or custom databases (DuckDB, ClickHouse, SQLite)**.
- Optionally bundled with `pg_hqsphere` rights under a single Enterprise OEM agreement.

---

## When Do You NOT Need a Commercial License?

You **do NOT** need a commercial license if:
- You use `pg_hqsphere` or `HQ-Sphere Core` for personal research, benchmarking, or local evaluation; or
- Your entire combined application, database service, or product is released under **GNU AGPL-3.0**.

## Clean Dependency Pedigree

All third-party Rust dependencies in `Cargo.toml` use permissive licenses (`MIT` / `Apache-2.0`). No third-party GPL/AGPL crates are linked into `libhq_sphere.a` or `pg_hqsphere.so`.

## Obtaining a Commercial License

To request commercial licensing terms, enterprise evaluation, or OEM pricing, please contact the copyright holder / project maintainer:

- **Maintainer:** Zhdan Parfenov
- **Contact:** open an issue labeled `commercial-licensing` or reach out via the repository owner's contact details.

---

## Кратко на русском

Весь репозиторий — и **расширение для PostgreSQL (`pg_hqsphere`)**, и **базовый движок `HQ-Sphere Core`** (Rust-библиотека, C ABI `libhq_sphere.a`, CLI `hqs`) — распространяется под **единой двойной лицензией `AGPL-3.0 + Commercial`**:

- **Бесплатно под AGPL-3.0:** для open-source проектов, исследований, локальных тестов и сервисов с открытым исходным кодом под AGPL-3.0.
- **Единая защита без обхода:** нельзя взять ядро алгоритма `HQ-Sphere Core` и обернуть его в закрытый плагин для БД или закрытый SaaS без коммерческой лицензии — AGPL-3.0 защищает и ядро, и расширение целиком.
- **Два коммерческих тарифа:**
  1. **`pg_hqsphere` Server License** — для запуска расширения в закрытом PostgreSQL-продакшене (SaaS, маркетплейсы, антифрод, медиа, DLP).
  2. **`HQ-Sphere Core` OEM / SDK License** — для встраивания самого движка (Rust / C ABI / CLI) в проприетарное ПО, EDR/SIEM/DLP-шлюзы и другие базы данных.
- Все сторонние зависимости в `Cargo.toml` — строго `MIT`/`Apache-2.0`.
