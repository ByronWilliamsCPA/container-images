#!/usr/bin/env bash
set -eu -o pipefail
shopt -s inherit_errexit
# Image HEALTHCHECK: healthy once the server accepts connections on
# 127.0.0.1:5432. The server listens on the unix socket only while the
# entrypoint wrapper runs init scripts, so this also stays unhealthy until
# init has finished.
#
# It names the configured superuser and database (plain or _FILE, resolved
# the way the DHI entrypoint does) so the probe never asks for a role or
# database that does not exist, which the server would log as FATAL on every
# interval. Never prints the values.
#
# #ASSUME: the server listens on port 5432 (the default; pac does not change
#   it). A consumer that sets `-c port=...` must override the HEALTHCHECK.
# #VERIFY: smoke.sh runs with POSTGRES_USER other than postgres and asserts
#   the container log has no FATAL line after several health intervals.

read_var() {
	local var="$1" default="$2" file_var="${1}_FILE" value
	if [ -n "${!file_var:-}" ]; then
		value="$(< "${!file_var}")"
	else
		value="${!var:-$default}"
	fi
	printf '%s' "$value"
}
user="$(read_var POSTGRES_USER postgres)"
db="$(read_var POSTGRES_DB "$user")"
exec pg_isready -q -h 127.0.0.1 -p 5432 -U "$user" -d "$db"
