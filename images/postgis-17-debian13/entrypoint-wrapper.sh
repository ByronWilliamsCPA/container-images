#!/usr/bin/env bash
set -eu -o pipefail
# Wrapper for the DHI postgres entrypoint, which does not implement
# /docker-entrypoint-initdb.d. On the first start with init scripts present it
# runs the unmodified upstream entrypoint (initdb, createdb) with the server
# on its unix socket only, runs the scripts, stops that server, then execs the
# upstream entrypoint. Every other start is a plain exec, so postgres ends up
# as PID 1 exactly as without the wrapper. Never logs environment values.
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

if [ "$(id -u)" -eq 0 ] || [ -s "$PGDATA/PG_VERSION" ] \
	|| ! compgen -G "$INITDIR/*" > /dev/null; then
	exec "$UPSTREAM" "$@"
fi

# Resolve user, database and password the way upstream does (plain or _FILE),
# into local variables only, so the upstream entrypoint sees the original env.
read_var() {
	local var="$1" default="$2" file_var="${1}_FILE"
	if [ -n "${!file_var:-}" ]; then
		printf '%s' "$(< "${!file_var}")"
	else
		printf '%s' "${!var:-$default}"
	fi
}
init_user="$(read_var POSTGRES_USER postgres)"
init_db="$(read_var POSTGRES_DB "$init_user")"
init_password="$(read_var POSTGRES_PASSWORD '')"

"$UPSTREAM" "$@" -c listen_addresses= &
pid=$!
trap 'kill -TERM "$pid" 2> /dev/null || true' TERM INT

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

export PGHOST="$SOCKDIR" PGUSER="$init_user" PGDATABASE="$init_db"
export PGPASSWORD="$init_password"
echo "ENTRYPOINT-WRAPPER: running init scripts"
for f in "$INITDIR"/*; do
	case "$f" in
		*.sh)
			if [ -x "$f" ]; then
				echo "ENTRYPOINT-WRAPPER: running ${f##*/}"
				"$f"
			else
				echo "ENTRYPOINT-WRAPPER: sourcing ${f##*/}"
				. "$f"
			fi
			;;
		*.sql)
			echo "ENTRYPOINT-WRAPPER: running ${f##*/}"
			psql -X -q -v ON_ERROR_STOP=1 -v VERBOSITY=terse -f "$f"
			;;
		*)
			echo "ENTRYPOINT-WRAPPER: ignoring ${f##*/}"
			;;
	esac
done
unset PGHOST PGUSER PGDATABASE PGPASSWORD init_password

pg_ctl -D "$PGDATA" -m fast -w stop > /dev/null
wait "$pid" || true
trap - TERM INT
echo "ENTRYPOINT-WRAPPER: init scripts complete"
exec "$UPSTREAM" "$@"
