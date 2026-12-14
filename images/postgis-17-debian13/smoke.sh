#!/usr/bin/env bash
set -eu -o pipefail
# Behavioural smoke test for the PostGIS derivative image. Builds nothing.
#
# Usage: smoke.sh <image-ref>
#
# Runs the image under the pac hardening profile (cap-drop ALL plus five
# caps, no-new-privileges, pids-limit 256, read-only rootfs with tmpfs for the
# data dir, /tmp and the socket dir, no published ports) with a synthetic
# init script set, and asserts observed effects. A second run on a named
# volume proves the init scripts do not run again after a restart.
# Prints only PASS/FAIL lines and counts; exits non-zero on any failure.
# Creates and removes only cr-postgis-smoke-<pid>* containers and volume.

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
	echo "usage: $0 <image-ref>" >&2
	exit 2
fi
IMAGE="$1"
PREFIX="cr-postgis-smoke-$$"
CTR="$PREFIX"
CTR_VOL="$PREFIX-vol"
VOLUME="$PREFIX-data"
WORK="$(mktemp -d)"
PASSES=0
FAILS=0

cleanup() {
	docker rm -f "$CTR" "$CTR_VOL" > /dev/null 2>&1 || true
	docker volume rm "$VOLUME" > /dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap cleanup EXIT

pass() { PASSES=$((PASSES + 1)); echo "PASS $1"; }
fail() { FAILS=$((FAILS + 1)); echo "FAIL $1"; }
check() {
	# check <name> <actual> <expected>; never prints the values.
	if [ "$2" = "$3" ]; then pass "$1"; else fail "$1"; fi
}

# Synthetic credentials, generated per run and never printed.
POSTGRES_USER=smoke
POSTGRES_DB=smokedb
POSTGRES_PASSWORD="$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
export POSTGRES_USER POSTGRES_DB POSTGRES_PASSWORD

# Synthetic init scripts: one executable .sh and one .sql, each inserting a
# marker row. A second run on the same data would add a second row.
INITDIR="$WORK/initdb"
mkdir -p "$INITDIR"
cat > "$INITDIR/10-marker.sh" << 'EOF'
#!/usr/bin/env bash
set -eu
psql -X -q -v ON_ERROR_STOP=1 -c \
	"CREATE TABLE IF NOT EXISTS smoke_marker (source text NOT NULL);
	 INSERT INTO smoke_marker (source) VALUES ('sh');"
EOF
cat > "$INITDIR/20-marker.sql" << 'EOF'
INSERT INTO smoke_marker (source) VALUES ('sql');
EOF
chmod 0755 "$WORK" "$INITDIR" "$INITDIR/10-marker.sh"
chmod 0644 "$INITDIR/20-marker.sql"

PG_FLAGS=(-c log_error_verbosity=terse -c log_min_error_statement=panic
	-c log_connections=on -c log_disconnections=on)

run_profile() {
	# run_profile <name> <data-mount-args...>
	local name="$1"
	shift
	docker run -d --name "$name" \
		--cap-drop ALL --cap-add CHOWN --cap-add SETGID --cap-add SETUID \
		--cap-add DAC_OVERRIDE --cap-add FOWNER \
		--security-opt no-new-privileges:true --pids-limit 256 --memory 1g \
		--read-only "$@" \
		--tmpfs /tmp:mode=1777 \
		--tmpfs /var/run/postgresql:uid=70,gid=70,mode=0775 \
		-e POSTGRES_USER -e POSTGRES_DB -e POSTGRES_PASSWORD \
		-v "$INITDIR:/docker-entrypoint-initdb.d:ro" \
		"$IMAGE" "${PG_FLAGS[@]}" > /dev/null
}

wait_healthy() {
	# wait_healthy <name>: 0 when healthy, 1 on exit or timeout (120 s).
	local name="$1" status i
	for i in $(seq 1 120); do
		status="$(docker inspect -f '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' "$name" 2> /dev/null || echo gone)"
		case "$status" in
			"running healthy") return 0 ;;
			exited* | dead* | gone) return 1 ;;
		esac
		sleep 1
	done
	return 1
}

sql() {
	# sql <container> <query>: unix-socket query, tuples only, unaligned,
	# quiet (no command tags).
	docker exec "$1" psql -X -q -At -v ON_ERROR_STOP=1 -h /var/run/postgresql \
		-U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$2" 2> /dev/null || echo "ERR"
}

log_count() {
	# log_count <container> <fixed-string>: occurrences in the container log.
	docker logs "$1" 2>&1 | grep -c -F -- "$2" || true
}

# ---------------------------------------------------------------------------
# Run 1: tmpfs data dir, full assertion set.
# ---------------------------------------------------------------------------
run_profile "$CTR" --tmpfs /var/lib/postgresql/data:uid=70,gid=70,mode=0700
if wait_healthy "$CTR"; then pass "healthy"; else fail "healthy"; fi

check "no published ports" "$(docker port "$CTR" | wc -l)" "0"
check "create extension postgis" \
	"$(sql "$CTR" 'CREATE EXTENSION IF NOT EXISTS postgis; SELECT 1')" "1"
check "create extension pg_trgm" \
	"$(sql "$CTR" 'CREATE EXTENSION IF NOT EXISTS pg_trgm; SELECT 1')" "1"
check "extensions installed (count 2)" \
	"$(sql "$CTR" "SELECT count(*) FROM pg_extension WHERE extname IN ('postgis','pg_trgm')")" "2"
check "postgis_full_version mentions 3.5" \
	"$(sql "$CTR" "SELECT postgis_full_version() LIKE 'POSTGIS=\"3.5.%'")" "t"
check "ST_Transform 4326->2992 x" \
	"$(sql "$CTR" 'SELECT round(ST_X(ST_Transform(ST_SetSRID(ST_MakePoint(-123.0, 44.9), 4326), 2992)))')" "664715"
check "ST_Transform 4326->2992 y" \
	"$(sql "$CTR" 'SELECT round(ST_Y(ST_Transform(ST_SetSRID(ST_MakePoint(-123.0, 44.9), 4326), 2992)))')" "1158050"
check "pg_trgm similarity works" \
	"$(sql "$CTR" "SELECT similarity('postgis', 'postgres') > 0")" "t"
check "init .sh ran once (marker rows 1)" \
	"$(sql "$CTR" "SELECT count(*) FROM smoke_marker WHERE source = 'sh'")" "1"
check "init .sql ran once (marker rows 1)" \
	"$(sql "$CTR" "SELECT count(*) FROM smoke_marker WHERE source = 'sql'")" "1"

# Process identity: PID 1 is postgres itself (the wrapper exec'd) as uid 70.
check "pid 1 is postgres" \
	"$(docker exec "$CTR" cat /proc/1/comm 2> /dev/null || echo ERR)" "postgres"
uids="$(docker exec "$CTR" sh -c 'while read -r k a b c d; do if [ "$k" = Uid: ]; then echo "$a $b $c $d"; fi; done < /proc/1/status' 2> /dev/null || echo ERR)"
check "pid 1 uid is 70 (real, effective, saved, fs)" "$uids" "70 70 70 70"

# Read-only rootfs: a write to an image path must fail with EROFS.
ro_out="$(docker exec "$CTR" sh -c ': > /usr/local/bin/ro-probe' 2>&1 || true)"
case "$ro_out" in
	*"Read-only file system"*) pass "image path write fails read-only" ;;
	*) fail "image path write fails read-only" ;;
esac

# Statement logging: provoke an error carrying a sentinel, then make sure
# neither statement text nor the sentinel nor the password reaches the log.
sentinel="smoke_sentinel_$$"
sql "$CTR" "SELECT 1 / 0 AS $sentinel" > /dev/null
# The provoked error itself must be logged, or the checks below prove nothing.
if [ "$(log_count "$CTR" 'division by zero')" -ge 1 ]; then
	pass "provoked error reached the log"
else
	fail "provoked error reached the log"
fi
check "no statement: text in log" "$(docker logs "$CTR" 2>&1 | grep -c -i -F 'statement:' || true)" "0"
check "no sentinel SQL in log" "$(log_count "$CTR" "$sentinel")" "0"
check "no password in log" "$(log_count "$CTR" "$POSTGRES_PASSWORD")" "0"
check "init scripts announced once" "$(log_count "$CTR" 'ENTRYPOINT-WRAPPER: running init scripts')" "1"

ldd_out="$(docker exec "$CTR" ldd /usr/lib/postgresql/17/lib/postgis-3.so 2>&1 || echo ERR)"
case "$ldd_out" in
	*"not found"* | ERR) fail "postgis-3.so libraries resolve" ;;
	*) pass "postgis-3.so libraries resolve" ;;
esac

# ---------------------------------------------------------------------------
# Run 2: named volume, same profile; init must not repeat after a restart.
# ---------------------------------------------------------------------------
docker volume create "$VOLUME" > /dev/null
run_profile "$CTR_VOL" -v "$VOLUME:/var/lib/postgresql/data"
if wait_healthy "$CTR_VOL"; then pass "volume run healthy"; else fail "volume run healthy"; fi
check "volume run marker rows 2 before restart" \
	"$(sql "$CTR_VOL" 'SELECT count(*) FROM smoke_marker')" "2"
docker restart "$CTR_VOL" > /dev/null
if wait_healthy "$CTR_VOL"; then pass "volume run healthy after restart"; else fail "volume run healthy after restart"; fi
check "volume run marker rows 2 after restart" \
	"$(sql "$CTR_VOL" 'SELECT count(*) FROM smoke_marker')" "2"
check "volume run init announced once across restart" \
	"$(log_count "$CTR_VOL" 'ENTRYPOINT-WRAPPER: running init scripts')" "1"

echo "SUMMARY pass=$PASSES fail=$FAILS"
if [ "$FAILS" -ne 0 ]; then
	exit 1
fi
