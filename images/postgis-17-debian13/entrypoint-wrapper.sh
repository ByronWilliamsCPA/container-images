#!/usr/bin/env bash
set -eu -o pipefail
shopt -s inherit_errexit nullglob
# Wrapper for the DHI postgres entrypoint, which does not implement
# /docker-entrypoint-initdb.d. On the first start (no cluster yet) it runs the
# unmodified upstream entrypoint (initdb, createdb) with the server on its
# unix socket only, runs the init scripts, stops that server, records that
# init completed, then execs the upstream entrypoint. A later start on a
# cluster with that record is a plain exec, so postgres ends up as PID 1
# exactly as without the wrapper. Never logs environment values or SQL.
#
# #ASSUME: the upstream entrypoint skips initdb when $PGDATA/PG_VERSION exists
#   and ends with `exec postgres "$@"`, so the background pid becomes the
#   postmaster pid recorded in postmaster.pid.
# #VERIFY: smoke.sh asserts the init scripts ran exactly once across a
#   restart and that PID 1 is postgres; re-read the upstream entrypoint on
#   every base digest bump.

UPSTREAM=/usr/local/bin/docker-entrypoint.sh
INITDIR=/docker-entrypoint-initdb.d
SOCKDIR=/var/run/postgresql
# Init state lives in the data dir: it is the only path uid 70 can write
# under a read-only rootfs, and it travels with the volume. PostgreSQL
# ignores unknown files in the data dir root. MARKER exists only after every
# init script succeeded and the init server stopped cleanly; SENTINEL exists
# while init runs and stays behind if it fails or is interrupted.
MARKER="$PGDATA/.entrypoint-wrapper-init-complete"
SENTINEL="$PGDATA/.entrypoint-wrapper-init-incomplete"

refuse() {
	echo "ENTRYPOINT-WRAPPER: refusing to start: $1" >&2
	exit 1
}

# #CRITICAL: root must never reach the upstream entrypoint. Its root path
#   drops privileges with gosu and would skip the init-state checks and the
#   init scripts below. The refusal is explicit so it does not depend on the
#   base lacking gosu.
# #VERIFY: smoke.sh runs the image with --user 0 and asserts a non-zero exit
#   and the refusal line.
if [ "$(id -u)" -eq 0 ]; then
	refuse "this image must run as uid 70 (postgres), not as root"
fi

# #CRITICAL: a half-initialised cluster must never start. Without this check
#   PostgreSQL would run crash recovery and report healthy with only some
#   init scripts applied (missing roles, grants or schemas).
# #ASSUME: refusing is safer than deleting. The wrapper never removes data:
#   a wrong guess about who created a directory, or a mount mistake, would
#   destroy a populated database, and the half-built cluster is evidence the
#   operator may want. Wiping the volume stays a deliberate operator step.
# #VERIFY: smoke.sh runs a failing init script and a stop during init, and
#   asserts both exit non-zero and that a restart on the same volume exits
#   non-zero without ever becoming healthy.
if [ -e "$SENTINEL" ]; then
	refuse "first-start initialisation did not complete (an init script failed or the container was stopped during init). Remove the data volume and start again (see README)."
fi
if [ -s "$PGDATA/PG_VERSION" ]; then
	if [ -e "$MARKER" ]; then
		exec "$UPSTREAM" "$@"
	fi
	refuse "the data directory holds a cluster without the init-complete marker, so it is unknown whether its init scripts ran. Remove the data volume, or adopt a cluster known to be complete as described in the README."
fi

# First start: no cluster yet.

# Resolve user, database and password the way upstream does (plain or _FILE),
# into local variables only, so the upstream entrypoint sees the original env.
read_var() {
	local var="$1" default="$2" file_var="${1}_FILE" value
	if [ -n "${!file_var:-}" ]; then
		value="$(< "${!file_var}")"
	else
		value="${!var:-$default}"
	fi
	printf '%s' "$value"
}
init_user="$(read_var POSTGRES_USER postgres)"
init_db="$(read_var POSTGRES_DB "$init_user")"
init_password="$(read_var POSTGRES_PASSWORD '')"

pid=""
child=""

# On any exit before init completes: stop the running script and the init
# server cleanly, mark the cluster incomplete (if initdb got far enough to
# create one) and exit non-zero.
fail_init() {
	local rc=$?
	local marked=no
	trap - EXIT
	trap '' TERM INT
	set +e
	if [ -n "$child" ]; then
		kill -TERM "$child" 2> /dev/null
	fi
	if [ -n "$pid" ]; then
		kill -TERM "$pid" 2> /dev/null
	fi
	if pg_ctl -D "$PGDATA" status > /dev/null 2>&1; then
		pg_ctl -D "$PGDATA" -m fast -w -t 8 stop > /dev/null 2>&1 \
			|| pg_ctl -D "$PGDATA" -m immediate -w -t 5 stop > /dev/null 2>&1
	fi
	if [ -n "$pid" ]; then
		wait "$pid" 2> /dev/null
	fi
	if [ -s "$PGDATA/PG_VERSION" ]; then
		: > "$SENTINEL" 2> /dev/null && marked=yes
	fi
	if [ "$marked" = yes ]; then
		echo "ENTRYPOINT-WRAPPER: first-start initialisation failed; the data directory is marked incomplete" >&2
	elif [ -s "$PGDATA/PG_VERSION" ]; then
		echo "ENTRYPOINT-WRAPPER: first-start initialisation failed; the incomplete marker could not be written, so the next start refuses the cluster as having no init-complete marker" >&2
	else
		echo "ENTRYPOINT-WRAPPER: first-start initialisation failed before initdb created a cluster; no incomplete marker was written and the next start runs first-start initialisation again" >&2
	fi
	if [ "$rc" -eq 0 ]; then
		rc=1
	fi
	exit "$rc"
}
# Bash runs a trap only between foreground commands, so every long step
# below runs in the background and is collected with `wait`, which a trapped
# signal interrupts at once. As PID 1 the wrapper ignores TERM and INT
# unless a handler is installed, so install them before anything starts.
trap fail_init EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

"$UPSTREAM" "$@" -c listen_addresses= &
pid=$!

# Upstream may run a temporary server for createdb first; only the exec'd
# final postgres writes our pid into postmaster.pid, so wait for that one.
until [ "$(head -n 1 "$PGDATA/postmaster.pid" 2> /dev/null)" = "$pid" ] \
	&& pg_isready -q -h "$SOCKDIR" -U "$init_user" -d "$init_db"; do
	if ! kill -0 "$pid" 2> /dev/null; then
		echo "ENTRYPOINT-WRAPPER: init server exited before ready" >&2
		exit 1
	fi
	sleep 0.5
done
: > "$SENTINEL"

export PGHOST="$SOCKDIR" PGUSER="$init_user" PGDATABASE="$init_db"
export PGPASSWORD="$init_password"
echo "ENTRYPOINT-WRAPPER: running init scripts"
for f in "$INITDIR"/*; do
	case "$f" in
		*.sh)
			if [ -x "$f" ]; then
				echo "ENTRYPOINT-WRAPPER: running ${f##*/}"
				"$f" &
				child=$!
				wait "$child"
				child=""
			else
				echo "ENTRYPOINT-WRAPPER: sourcing ${f##*/}"
				# Sourced on purpose (same contract as the official image);
				# the file is chosen at runtime, so there is nothing to follow.
				# shellcheck source=/dev/null
				. "$f"
			fi
			;;
		*.sql)
			echo "ENTRYPOINT-WRAPPER: running ${f##*/}"
			# Result rows go to /dev/null: they may carry sensitive data and the
			# container log must not. Errors go to stderr and still fail init.
			psql -X -q -v ON_ERROR_STOP=1 -v VERBOSITY=terse -f "$f" > /dev/null &
			child=$!
			wait "$child"
			child=""
			;;
		*)
			echo "ENTRYPOINT-WRAPPER: ignoring ${f##*/}"
			;;
	esac
done
unset PGHOST PGUSER PGDATABASE PGPASSWORD init_password

pg_ctl -D "$PGDATA" -m fast -w stop > /dev/null
# The postmaster exits 0 only after a clean shutdown; anything else fails init.
wait "$pid"
pid=""

# Init is complete and the cluster is stopped: from here a stop signal just
# exits. The rename is atomic, so an interruption leaves the sentinel behind
# and the next start refuses rather than trusting a half-written record.
trap - EXIT
mv -f "$SENTINEL" "$MARKER"
echo "ENTRYPOINT-WRAPPER: init scripts complete"
exec "$UPSTREAM" "$@"
