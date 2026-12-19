#!/usr/bin/env bash
# Run on a disposable cluster with the extension files already installed.
# Only drop databases created successfully by this invocation.
set -euo pipefail
cd "$(dirname "$0")/.."
export PGCLIENTENCODING=UTF8
dbs=()
cleanup() {
    for db in "${dbs[@]}"; do dropdb "$db"; done
}
trap cleanup EXIT
new_db() {
    db="hqs_test_${1}_$$_${2:-main}"
    createdb -T template0 --locale=C -E "$1" "$db"
    dbs+=("$db")
}
sql() { psql -X -v ON_ERROR_STOP=1 -qAt -d "$db" "$@"; }

for version in 0.1.0 0.2.0; do
    new_db UTF8 "$version"
    sql -v old_version="$version" -v rows=64 -f sql/test_probe_setup.sql
    sql -v rows=64 -f sql/test_probe_upgrade.sql
    echo "Passed $version to 0.2.1 probe upgrade"
done
new_db UTF8
sql -f sql/test_pg_hqsphere.sql
sql -f sql/test_pr03_oracle_and_encodings.sql
hashes="SELECT hq_simhash('café'), hq_simhash('cafè'), hq_simhash('caf')"
want=$(sql -c "$hashes")
test "$(printf '%s\n' "$want" | tr '|' '\n' | sort -u | wc -l | tr -d ' ')" = 3
for enc in LATIN1 WIN1252; do
    new_db "$enc"
    sql <<'SQL'
CREATE SCHEMA hqs;
CREATE EXTENSION pg_hqsphere WITH SCHEMA hqs VERSION '0.1.0';
SET search_path = hqs, public;
CREATE TABLE doc (t text);
INSERT INTO doc VALUES ('café'),('cafè'),('caf');
CREATE INDEX doc_hash ON doc(hq_simhash(t));
DO $$ BEGIN
    IF (SELECT count(DISTINCT hq_simhash(t)) FROM doc) <> 1 THEN
        RAISE EXCEPTION 'Unexpected change to legacy non-UTF8 keys before upgrade';
    END IF;
END $$;
ALTER EXTENSION pg_hqsphere UPDATE TO '0.2.0';
REINDEX INDEX doc_hash;
ALTER EXTENSION pg_hqsphere UPDATE TO '0.2.1';
DO $$ BEGIN
    IF (SELECT count(DISTINCT hq_simhash(t)) FROM doc) <> 3 THEN
        RAISE EXCEPTION 'Server encoding was not converted';
    END IF;
END $$;
SQL
    test "$(sql -c "SET search_path=hqs,public; $hashes")" = "$want"
    if [ "$enc" = LATIN1 ]; then
        sql -c 'SET search_path=hqs,public' -f sql/test_pr03_oracle_and_encodings.sql
    fi
    echo "Passed $enc upgrade, reindex and UTF8 parity"
done
new_db SQL_ASCII
sql <<'SQL'
CREATE EXTENSION pg_hqsphere;
DO $$ BEGIN
    PERFORM hq_simhash('ascii');
    BEGIN
        PERFORM hq_simhash(convert_from(decode('ff','hex'),'SQL_ASCII'));
        RAISE EXCEPTION 'Expected SQL_ASCII to reject high bytes';
    EXCEPTION WHEN character_not_in_repertoire THEN NULL;
    END;
END $$;
SQL
echo "Passed SQL_ASCII"
