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
# volume proves the init scripts do not run again after a restart and that a
# stop is graceful. Two more runs on named volumes prove that a failing init
# script, or a stop during init, exits non-zero and leaves a data dir the next
# start refuses instead of reporting healthy. A last run as root proves the
# wrapper refuses it. During first-start init a probe script records, inside
# the container, that the init server has no TCP listener.
# Prints only PASS/FAIL lines and counts; exits non-zero on any failure.
# Creates and removes only cr-postgis-smoke-<pid>* containers and volumes.

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
	echo "usage: $0 <image-ref>" >&2
	exit 2
fi
IMAGE="$1"
PREFIX="cr-postgis-smoke-$$"
CTR="$PREFIX"
CTR_VOL="$PREFIX-vol"
CTR_FAIL="$PREFIX-fail"
CTR_STOP="$PREFIX-stop"
CTR_ROOT="$PREFIX-root"
VOLUME="$PREFIX-data"
VOL_FAIL="$PREFIX-fail-data"
VOL_STOP="$PREFIX-stop-data"
WORK="$(mktemp -d)"
PASSES=0
FAILS=0

cleanup() {
	docker rm -f "$CTR" "$CTR_VOL" "$CTR_FAIL" "$CTR_STOP" "$CTR_ROOT" > /dev/null 2>&1 || true
	docker volume rm "$VOLUME" "$VOL_FAIL" "$VOL_STOP" > /dev/null 2>&1 || true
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
# The SELECT result row must not reach the container log (sensitive data rule).
cat > "$INITDIR/20-marker.sql" << 'EOF'
INSERT INTO smoke_marker (source) VALUES ('sql');
SELECT 'marker-value-sql-result' AS leaked;
EOF
# Probe run during init (first alphabetically): records listen_addresses, its
# source and the count of TCP listeners on 5432 (hex 1538) into a file on the
# container's tmpfs /tmp, never into the log. The same counter is reused after
# init, when the final server does listen, so the probe cannot be vacuous.
COUNT_LISTENERS='n=0; for f in /proc/net/tcp /proc/net/tcp6; do [ -r "$f" ] || continue; while read -r _ laddr _ st _; do if [ "$st" = 0A ] && [ "${laddr##*:}" = 1538 ]; then n=$((n + 1)); fi; done < "$f"; done; echo "$n"'
{
	printf '%s\n' '#!/usr/bin/env bash' 'set -eu'
	printf 'listeners="$(%s)"\n' "$COUNT_LISTENERS"
	printf '%s\n' \
		'q() { psql -X -q -At -v ON_ERROR_STOP=1 -c "$1"; }' \
		'{' \
		'	echo "listen_addresses=[$(q "SHOW listen_addresses")]"' \
		'	echo "source=$(q "SELECT source FROM pg_settings WHERE name = '"'"'listen_addresses'"'"'")"' \
		'	echo "tcp_listeners_5432=$listeners"' \
		'} > /tmp/init-listen-probe'
} > "$INITDIR/05-listen-probe.sh"
chmod 0755 "$WORK" "$INITDIR" "$INITDIR/05-listen-probe.sh" "$INITDIR/10-marker.sh"
chmod 0644 "$INITDIR/20-marker.sql"

# Failing init set: the first script succeeds, the second fails.
FAILDIR="$WORK/initdb-fail"
mkdir -p "$FAILDIR"
printf '%s\n' 'CREATE TABLE smoke_fail_marker (n int);' \
	'INSERT INTO smoke_fail_marker VALUES (1);' > "$FAILDIR/10-ok.sql"
printf '%s\n' 'SELECT 1 / 0;' > "$FAILDIR/20-fail.sql"

# Slow init set: a script that is still running when the container is stopped.
SLOWDIR="$WORK/initdb-slow"
mkdir -p "$SLOWDIR"
printf '%s\n' '#!/usr/bin/env bash' 'sleep 60' > "$SLOWDIR/10-slow.sh"
chmod 0755 "$FAILDIR" "$SLOWDIR" "$SLOWDIR/10-slow.sh"
chmod 0644 "$FAILDIR/10-ok.sql" "$FAILDIR/20-fail.sql"

PG_FLAGS=(-c log_error_verbosity=terse -c log_min_error_statement=panic
	-c log_connections=on -c log_disconnections=on)

run_profile() {
	# run_profile <name> <init-dir> <data-mount-args...>
	local name="$1" initdir="$2"
	shift 2
	docker run -d --name "$name" \
		--cap-drop ALL --cap-add CHOWN --cap-add SETGID --cap-add SETUID \
		--cap-add DAC_OVERRIDE --cap-add FOWNER \
		--security-opt no-new-privileges:true --pids-limit 256 --memory 1g \
		--read-only "$@" \
		--tmpfs /tmp:mode=1777 \
		--tmpfs /var/run/postgresql:uid=70,gid=70,mode=0775 \
		-e POSTGRES_USER -e POSTGRES_DB -e POSTGRES_PASSWORD \
		-v "$initdir:/docker-entrypoint-initdb.d:ro" \
		"$IMAGE" "${PG_FLAGS[@]}" > /dev/null
}

wait_healthy() {
	# wait_healthy <name>: 0 when healthy, 1 on exit or timeout (120 s).
	local name="$1" status _
	for _ in $(seq 1 120); do
		status="$(docker inspect -f '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' "$name" 2> /dev/null || echo gone)"
		case "$status" in
			"running healthy") return 0 ;;
			exited* | dead* | gone) return 1 ;;
		esac
		sleep 1
	done
	return 1
}

wait_exited() {
	# wait_exited <name>: 0 once the container has stopped, 1 after 120 s.
	local name="$1" status _
	for _ in $(seq 1 240); do
		status="$(docker inspect -f '{{.State.Status}}' "$name" 2> /dev/null || echo gone)"
		case "$status" in
			exited | dead | gone) return 0 ;;
		esac
		sleep 0.5
	done
	return 1
}

exit_code() {
	docker inspect -f '{{.State.ExitCode}}' "$1" 2> /dev/null || echo ERR
}

health() {
	docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$1" 2> /dev/null || echo ERR
}

timed_stop() {
	# timed_stop <name>: docker stop with a 10 s grace; prints elapsed seconds.
	local start
	start="$(date +%s)"
	docker stop -t 10 "$1" > /dev/null
	echo "$(($(date +%s) - start))"
}

refused_restart() {
	# refused_restart <name> <label>: a restart on the same data must exit
	# non-zero, refuse with the wrapper message and never run crash recovery.
	local name="$1" label="$2" code
	docker start "$name" > /dev/null
	if wait_exited "$name"; then code="$(exit_code "$name")"; else code=timeout; fi
	case "$code" in
		0 | timeout | ERR) fail "$label: restart exits non-zero" ;;
		*) pass "$label: restart exits non-zero" ;;
	esac
	if [ "$(health "$name")" = healthy ]; then
		fail "$label: restart never healthy"
	else
		pass "$label: restart never healthy"
	fi
	check "$label: restart refuses the incomplete data dir" \
		"$(log_count "$name" 'ENTRYPOINT-WRAPPER: refusing to start')" "1"
	check "$label: restart runs no crash recovery" \
		"$(log_count "$name" 'automatic recovery in progress')" "0"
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
run_profile "$CTR" "$INITDIR" --tmpfs /var/lib/postgresql/data:uid=70,gid=70,mode=0700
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
# No proj.db is shipped (README "Not included"): the EPSG registry is empty.
check "no proj.db: postgis_srs_codes is empty" \
	"$(sql "$CTR" "SELECT count(*) FROM postgis_srs_codes('EPSG')")" "0"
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
check "init .sql result rows not in log" "$(log_count "$CTR" 'marker-value-sql-result')" "0"

# Socket-only init: the probe ran inside the init server's window.
probe="$(docker exec "$CTR" cat /tmp/init-listen-probe 2> /dev/null || echo ERR)"
check "init server has no TCP listener: listen_addresses=[]" \
	"$(printf '%s\n' "$probe" | head -n 1)" "listen_addresses=[]"
check "init server has no TCP listener: set from the command line" \
	"$(printf '%s\n' "$probe" | sed -n 2p)" "source=command line"
check "init server has no TCP listener: none on 5432 during init" \
	"$(printf '%s\n' "$probe" | sed -n 3p)" "tcp_listeners_5432=0"
# Counter sanity: the running final server does listen on 5432.
final_listeners="$(docker exec "$CTR" bash -c "$COUNT_LISTENERS" 2> /dev/null || echo 0)"
if [ "$final_listeners" -ge 1 ]; then
	pass "listener counter sees the final server on 5432"
else
	fail "listener counter sees the final server on 5432"
fi

# The image HEALTHCHECK names the configured role (smoke, not postgres), so
# health probes must not log FATAL. Let several health intervals pass first.
# A probe that lands in the few milliseconds of server startup gets "the
# database system is starting up", which is not what this guards against.
sleep 25
check "no FATAL in log after health intervals" \
	"$(docker logs "$CTR" 2>&1 | grep -F 'FATAL' | grep -c -v -F 'the database system is starting up' || true)" "0"

ldd_out="$(docker exec "$CTR" ldd /usr/lib/postgresql/17/lib/postgis-3.so 2>&1 || echo ERR)"
case "$ldd_out" in
	*"not found"* | ERR) fail "postgis-3.so libraries resolve" ;;
	*) pass "postgis-3.so libraries resolve" ;;
esac

# ---------------------------------------------------------------------------
# Run 2: named volume, same profile; init must not repeat after a restart.
# ---------------------------------------------------------------------------
docker volume create "$VOLUME" > /dev/null
run_profile "$CTR_VOL" "$INITDIR" -v "$VOLUME:/var/lib/postgresql/data"
if wait_healthy "$CTR_VOL"; then pass "volume run healthy"; else fail "volume run healthy"; fi
check "volume run marker rows 2 before restart" \
	"$(sql "$CTR_VOL" 'SELECT count(*) FROM smoke_marker')" "2"
docker restart "$CTR_VOL" > /dev/null
if wait_healthy "$CTR_VOL"; then pass "volume run healthy after restart"; else fail "volume run healthy after restart"; fi
check "volume run marker rows 2 after restart" \
	"$(sql "$CTR_VOL" 'SELECT count(*) FROM smoke_marker')" "2"
check "volume run init announced once across restart" \
	"$(log_count "$CTR_VOL" 'ENTRYPOINT-WRAPPER: running init scripts')" "1"

# Graceful stop: SIGINT reaches postgres as PID 1, which shuts down fast.
elapsed="$(timed_stop "$CTR_VOL")"
if [ "$elapsed" -lt 10 ]; then pass "volume run stop under 10 s"; else fail "volume run stop under 10 s"; fi
check "volume run stop exit code 0" "$(exit_code "$CTR_VOL")" "0"

# ---------------------------------------------------------------------------
# Run 3: a failing init script must fail the container, and the next start on
# the same volume must refuse rather than report healthy.
# ---------------------------------------------------------------------------
docker volume create "$VOL_FAIL" > /dev/null
run_profile "$CTR_FAIL" "$FAILDIR" -v "$VOL_FAIL:/var/lib/postgresql/data"
if wait_exited "$CTR_FAIL"; then code="$(exit_code "$CTR_FAIL")"; else code=timeout; fi
case "$code" in
	0 | timeout | ERR) fail "failing init: container exits non-zero" ;;
	*) pass "failing init: container exits non-zero" ;;
esac
check "failing init: the error reaches the log" \
	"$([ "$(log_count "$CTR_FAIL" 'division by zero')" -ge 1 ] && echo yes || echo no)" "yes"
refused_restart "$CTR_FAIL" "failing init"

# ---------------------------------------------------------------------------
# Run 4: a stop while an init script runs must stop the init server and exit
# non-zero promptly (no SIGKILL), and the next start must refuse.
# ---------------------------------------------------------------------------
docker volume create "$VOL_STOP" > /dev/null
run_profile "$CTR_STOP" "$SLOWDIR" -v "$VOL_STOP:/var/lib/postgresql/data"
for _ in $(seq 1 240); do
	if [ "$(log_count "$CTR_STOP" 'ENTRYPOINT-WRAPPER: running 10-slow.sh')" -ge 1 ]; then
		break
	fi
	sleep 0.5
done
# Upstream's temporary createdb server already logged one shutdown line.
shutdowns="$(log_count "$CTR_STOP" 'database system is shut down')"
elapsed="$(timed_stop "$CTR_STOP")"
if [ "$elapsed" -le 5 ]; then pass "stop during init within 5 s"; else fail "stop during init within 5 s"; fi
case "$(exit_code "$CTR_STOP")" in
	0 | 137 | ERR) fail "stop during init exits non-zero without SIGKILL" ;;
	*) pass "stop during init exits non-zero without SIGKILL" ;;
esac
if [ "$(log_count "$CTR_STOP" 'database system is shut down')" -gt "$shutdowns" ]; then
	pass "stop during init shuts the init server down"
else
	fail "stop during init shuts the init server down"
fi
refused_restart "$CTR_STOP" "stop during init"

# ---------------------------------------------------------------------------
# Run 5: started as root, the wrapper must refuse and exit non-zero.
# ---------------------------------------------------------------------------
docker run -d --name "$CTR_ROOT" --user 0 --read-only --tmpfs /tmp:mode=1777 \
	-e POSTGRES_PASSWORD "$IMAGE" > /dev/null
if wait_exited "$CTR_ROOT"; then code="$(exit_code "$CTR_ROOT")"; else code=timeout; fi
case "$code" in
	0 | timeout | ERR) fail "root: container exits non-zero" ;;
	*) pass "root: container exits non-zero" ;;
esac
check "root: wrapper refuses and names uid 70" \
	"$(log_count "$CTR_ROOT" 'refusing to start: this image must run as uid 70')" "1"
check "root: no init and no server started" \
	"$(log_count "$CTR_ROOT" 'ENTRYPOINT-WRAPPER: running init scripts')" "0"

echo "SUMMARY pass=$PASSES fail=$FAILS"
if [ "$FAILS" -ne 0 ]; then
	exit 1
fi
