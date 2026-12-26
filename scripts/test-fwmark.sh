#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run in an OpenWrt test container with a patched netbird.init as the first argument.
set -eu
[ -f /.dockerenv ]

src="${2:-/src}"
patched_init="$1"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

extra_command() { :; }
config_load() { :; }
config_get() {
	if [ "${real_uci:-0}" = 1 ]; then
		value="$(command uci -q get netbird.settings.fwmark_base)" || value=
	else
		value="$configured"
	fi
}
logger() { :; }

. "$patched_init"

check_base() {
	configured="$1"
	[ "$(fwmark_base)" = "$2" ] || {
		printf 'Unexpected firewall mark base for [%s]\n' "$configured" >&2
		exit 1
	}
}

check_base '' unset
check_base '0X01000000' 0x01000000
check_base ' 016777216 ' 0x01000000
check_base 4294967040 0xffffff00
check_base 0 invalid
check_base 0x01000001 invalid
check_base 4294967296 invalid
check_base '1e8' invalid

procd_open_instance() { :; }
procd_close_instance() { :; }
procd_set_param() { printf '%s\n' "$*"; }
procd_append_param() { printf '%s\n' "$*"; }
configured='16777216'
start_service > "$work/instance"
grep -qx 'env NB_FWMARK_BASE=0x01000000' "$work/instance"
grep -q '^env NB_\(STATE_DIR\|CONFIG\)=' "$work/instance"
if grep -q '^env NB_STATE_DIR=' "$work/instance"; then
	grep -qx 'env NB_DISABLE_SSH_CONFIG=1' "$work/instance"
	grep -qx 'env NB_DNS_STATE_FILE=/var/lib/netbird/state.json' "$work/instance"
fi
configured=
start_service > "$work/instance"
if grep -q NB_FWMARK_BASE "$work/instance"; then
	echo 'Clearing the mark must omit NB_FWMARK_BASE' >&2
	exit 1
fi

mkdir -p /usr/share/netbird
cp "$src/luci-app-netbird/root/usr/share/netbird/"nb-*.sh /usr/share/netbird/
. "$src/luci-app-netbird/root/etc/init.d/netbird-settings"

NB_FWMARK_BASE=0x01000000 sleep 30 &
pid=$!
sleep 1
[ "$(_fwmark_running "$pid")" = 0x01000000 ]
kill "$pid"
wait "$pid" 2>/dev/null || true

NB_SERVICE="$work/netbird.init"
NB_BINOP_LOCK="$work/binop"
NB_FWMARK_CLEAR="$work/clear"
NB_SETTINGS_PENDING="$work/pending"
NB_SETTINGS_APPLIED="$work/applied"
touch "$NB_SERVICE"
chmod +x "$NB_SERVICE"
cat > "$NB_SERVICE" <<'EOF'
#!/bin/sh
case "$1" in
	enabled) [ ! -e "${0%/*}/disabled" ] ;;
	start|stop) echo "$1" >> "${0%/*}/actions" ;;
esac
EOF

configured=16777216
version=0.82.0
legacy=0
connect_intent=1
real_uci=0
printf "config netbird 'settings'\n" > /etc/config/netbird
printf '42\n\n' > "$work/process"
: > "$work/actions"
_resolve_bin() { printf '/fake/netbird\n'; }
_nb_daemon_pid() { sed -n 1p "$work/process"; }
_fwmark_running() {
	[ ! -f "$work/vanished" ] && [ -n "$1" ] && sed -n 2p "$work/process"
}
_bool() { return 0; }
_sync_openwrt_zone_device() { :; }
_render_and_apply() {
	echo apply >> "$work/reload"
	[ ! -f "$work/reload-failure" ] || return 19
}
nb_sync_log_level() { :; }
procd_lock() { :; }
kill() { [ "$2" = "$(_nb_daemon_pid)" ]; }
printf '0\n' > "$work/clock"
_fwmark_now() { cat "$work/clock"; }
sleep() { printf '%s\n' "$(($(cat "$work/clock") + $1))" > "$work/clock"; }
ip() { return 1; }
nft() { return 1; }
uci() {
	case "$3" in
		netbird.settings.fwmark_base)
			if [ "$real_uci" = 1 ]; then command uci "$@"; else printf '%s' "$configured"; fi
			;;
		netbird.runtime.desired_connected) printf '%s' "$connect_intent" ;;
		*) command uci "$@" ;;
	esac
}
nb_run_bounded() {
	case "$3" in
		fwmark_base)
			echo "$3" >> "$work/probes"
			case "${read_failure:-}" in
				timeout) fwmark_base; return 124 ;;
				failed) return 1 ;;
				empty) return 0 ;;
				malformed) echo 0x010000ff; return 0 ;;
				unexpected) echo 'unexpected response'; return 0 ;;
			esac
			if [ "$legacy" = 1 ]; then
				printf 'Syntax: %s [command]\n\nAvailable commands:\n\tstart Start the service\n' "$NB_SERVICE"
			else
				fwmark_base
			fi
			;;
		version)
			echo version >> "$work/version-calls"
			printf '%s\n' "$version"
			[ ! -f "$work/version-error" ] &&
				{ [ ! -f "$work/version-once" ] || [ "$(wc -l < "$work/version-calls")" = 1 ]; }
			;;
		status)
			echo "$3" >> "$work/probes"
			if [ -f "$work/hold-verification" ] && [ "$(sed -n 2p "$work/process")" = 0x02000000 ]; then
				: > "$work/verification-started"
				while [ -f "$work/hold-verification" ]; do command sleep 1; done
			fi
			if [ -f "$work/status-timeout" ]; then
				printf 'Management: Connected\n'
				return 124
			fi
			if [ -f "$work/disconnected" ] ||
				{ [ -f "$work/expect-connection" ] && [ -n "$(sed -n 2p "$work/process")" ]; } ||
				{ [ -n "${late_connection:-}" ] && [ "$(sed -n 2p "$work/process")" = 0x03000000 ] &&
					[ "$(_fwmark_now)" -lt "$late_connection" ]; }; then
				printf 'Management: Disconnected\n'
			else
				printf 'Management: Connected\n'
			fi
			;;
		-4|-6)
			echo "$3" >> "$work/probes"
			if [ -f "$work/route-error" ] ||
				{ [ -f "$work/route-error-after" ] && [ "$(sed -n 2p "$work/process")" = 0x02000000 ]; }; then
				return 1
			fi
			if [ "$3" = -6 ]; then
				[ ! -f "$work/ipv4-only" ] || return 0
				if [ -f "$work/lose-ipv6" ] && [ "$(sed -n 2p "$work/process")" = 0x02000000 ]; then
					return 0
				fi
			fi
			if [ -f "$work/stale-rule" ]; then
				printf '110: from all fwmark 0x1bd00 lookup 7120\n'
			elif [ -f "$work/route-mark" ]; then
				mark="$(sed -n 2p "$work/process")"
				printf '110: not from all fwmark %s lookup 7120\n' "${mark:-0x0001bd00}"
				if [ -f "$work/rollback-residue" ] && [ "$mark" = 0x03000000 ] &&
					[ -f "$work/attempted" ]; then
					printf '110: not from all fwmark 0x02000000 lookup 7120\n'
				fi
			fi
			;;
		-n)
			echo "$3" >> "$work/probes"
			[ ! -f "$work/nft-error" ] || return 1
			if [ -f "$work/stale-nft" ] || [ -f "$work/nft-table-error" ]; then
				if [ "$5" = tables ]; then
					printf 'table ip netbird\n'
				elif [ "$6" = ip ]; then
					[ ! -f "$work/nft-table-error" ] || return 1
					printf 'ip daddr 192.0.2.0/24 meta mark set 0x0001bd20\n'
				fi
			fi
			;;
		stop) echo stop >> "$work/actions"; : > "$work/process" ;;
		start)
			echo start >> "$work/actions"
			local mark
			mark="$(fwmark_base)"
			if [ -f "$work/fail-start" ] && [ "$mark" = 0x02000000 ]; then
				return 1
			fi
			[ "$mark" != unset ] || mark=
			printf '43\n%s\n' "$mark" > "$work/process"
			if [ "$mark" = 0x02000000 ]; then
				: > "$work/attempted"
				if [ -f "$work/interrupt" ]; then
					command kill -TERM "$$"
				fi
			fi
			;;
		down)
			:
			;;
	esac
}

[ "$(fwmark_status)" = pending ]
connect_intent=0
touch "$work/disconnected"
reload_service
[ ! -s "$work/actions" ]
fwmark_apply
[ "$(fwmark_status)" = 'running 0x01000000' ]
[ "$(cat "$work/actions")" = "$(printf 'stop\nstart')" ]

: > "$work/actions"
rm "$work/disconnected"
connect_intent=1
configured=0x01000000
reload_service
[ ! -s "$work/actions" ]
configured=
fwmark_apply
[ "$(fwmark_status)" = default ]
[ "$(cat "$work/actions")" = "$(printf 'stop\nstart')" ]

: > "$work/actions"
configured=0x01000000
legacy=1
[ "$(fwmark_status)" = unsupported_init ]
fwmark_apply
legacy=0
version=0.59.13
[ "$(fwmark_status)" = unsupported_version ]
fwmark_apply
[ ! -s "$work/actions" ]

version=0.82.0
mkdir "$NB_BINOP_LOCK"
if fwmark_apply; then
	echo 'A binary operation must block the daemon restart' >&2
	exit 1
fi
[ ! -s "$work/actions" ]

rmdir "$NB_BINOP_LOCK"
real_uci=1
printf "config netbird 'settings'\n\toption fwmark_base '0x01000000'\n\toption hostname 'preserve-me'\n" > /etc/config/netbird
printf '43\n0x01000000\n' > "$work/process"
touch "$work/fail-start"
rc=0
fwmark_set 0x02000000 || rc=$?
[ "$rc" = 2 ]
[ "$(command uci -q get netbird.settings.fwmark_base)" = '0x01000000' ]
[ "$(command uci -q get netbird.settings.hostname)" = 'preserve-me' ]
[ "$(fwmark_status)" = 'running 0x01000000' ]
[ "$(cat "$work/actions")" = "$(printf 'stop\nstart\nstart')" ]

: > "$work/actions"
rm "$work/fail-start"
fwmark_set 0x02000000
[ "$(command uci -q get netbird.settings.fwmark_base)" = '0x02000000' ]
[ "$(fwmark_status)" = 'running 0x02000000' ]
fwmark_set 0x02000000
[ "$(cat "$work/actions")" = "$(printf 'stop\nstart')" ]

command uci set netbird.settings.hostname=staged
if fwmark_set 0x03000000; then
	echo 'A mark change must leave unrelated pending UCI changes staged' >&2
	exit 1
fi
grep -q "option hostname 'preserve-me'" /etc/config/netbird
[ "$(command uci -q get netbird.settings.hostname)" = staged ]
command uci revert netbird
fwmark_set ''
! command uci -q get netbird.settings.fwmark_base
[ "$(fwmark_status)" = default ]

for stale in stale-rule stale-nft; do
	touch "$work/$stale"
	rc=0
	fwmark_set 0x02000000 || rc=$?
	[ "$rc" = 2 ]
	! command uci -q get netbird.settings.fwmark_base
	[ "$(fwmark_status)" = default ]
	rm "$work/$stale"
done

touch "$work/expect-connection"
rc=0
fwmark_set 0x02000000 || rc=$?
[ "$rc" = 2 ]
[ "$(fwmark_status)" = default ]
[ "$(_fwmark_connection /fake/netbird)" = connected ]
rm "$work/expect-connection"

for failure in status-timeout route-error nft-error nft-table-error route-error-after; do
	: > "$work/actions"
	touch "$work/$failure"
	rc=0
	fwmark_set 0x02000000 || rc=$?
	case "$failure" in
		status-timeout) [ "$rc" = 4 ]; [ ! -s "$work/actions" ] ;;
		route-error-after) [ "$rc" = 5 ]; grep -q '^start$' "$work/actions" ;;
		*) [ "$rc" = 5 ]; [ ! -s "$work/actions" ] ;;
	esac
	! command uci -q get netbird.settings.fwmark_base
	[ -z "$(_fwmark_running "$(_nb_daemon_pid)")" ]
	rm "$work/$failure"
done

touch "$work/route-mark"
fwmark_set 0x02000000
[ "$(fwmark_status)" = 'verified 0x02000000' ]

late_connection=$(($(_fwmark_now) + 19))
NB_FWMARK_WAIT=36 _sync_fwmark_base /fake/netbird "$(_nb_daemon_pid)" 0x03000000
[ "$(_fwmark_now)" -ge "$late_connection" ]
[ "$(fwmark_status)" = 'verified 0x03000000' ]

check_unchanged() {
	[ "$(command uci -q get "$NB_FWMARK_OPTION")" = "$1" ]
	! command uci -q get "$NB_FWMARK_ROLLBACK"
	[ ! -s "$work/actions" ]
}

: > "$work/actions"
for read_failure in timeout failed empty malformed unexpected; do
	rc=0
	fwmark_apply || rc=$?
	[ "$rc" = 7 ]
	rc=0
	fwmark_set 0x02000000 || rc=$?
	[ "$rc" = 7 ]
	[ "$(fwmark_status)" = unknown ]
	check_unchanged 0x03000000
done
read_failure=

legacy=1
fwmark_set 0x02000000
check_unchanged 0x02000000
[ "$(fwmark_status)" = unsupported_init ]
: > "$work/reload"
reload_service
[ "$(cat "$work/reload")" = apply ]
check_unchanged 0x02000000
legacy=0

command uci set "$NB_FWMARK_OPTION=bad"
command uci commit netbird
[ "$(fwmark_status)" = invalid ]
rc=0
fwmark_apply || rc=$?
[ "$rc" = 8 ]
check_unchanged bad
fwmark_set 0x03000000
check_unchanged 0x03000000
command uci set "$NB_FWMARK_OPTION=bad"
command uci commit netbird
fwmark_set ''
! command uci -q get "$NB_FWMARK_OPTION"
[ "$(cat "$work/actions")" = "$(printf 'stop\nstart')" ]
! command uci -q get "$NB_FWMARK_ROLLBACK"

# A disappearing daemon must not block other settings with no mark to reconcile.
touch "$work/vanished"
: > "$work/actions"
: > "$work/probes"
: > "$work/reload"
reload_service
[ "$(cat "$work/reload")" = apply ]
[ "$(cat "$work/probes")" = status ]
[ ! -s "$work/actions" ]
touch "$work/reload-failure"
rc=0
reload_service || rc=$?
[ "$rc" = 19 ]
rm "$work/reload-failure"

# A pending clear or override needs a readable environment and must survive failure.
touch "$NB_FWMARK_CLEAR"
rc=0
fwmark_apply || rc=$?
[ "$rc" = 4 ]
[ -f "$NB_FWMARK_CLEAR" ]
command uci set "$NB_FWMARK_OPTION=0x03000000"
command uci commit netbird
rc=0
fwmark_set '' || rc=$?
[ "$rc" = 4 ]
check_unchanged 0x03000000
[ -f "$NB_FWMARK_CLEAR" ]
rm "$work/vanished" "$NB_FWMARK_CLEAR"

# Deleting a running override via SSH is reconciled by ordinary reload.
fwmark_apply
: > "$work/actions"
command uci delete "$NB_FWMARK_OPTION"
command uci commit netbird
reload_service
reload_service
[ "$(cat "$work/actions")" = "$(printf 'stop\nstart')" ]
[ "$(fwmark_status)" = default ]

fwmark_set 0x03000000
: > "$work/actions"
connect_intent=0
touch "$work/disconnected"
fwmark_set ''
[ -f "$NB_FWMARK_CLEAR" ]
reload_service
[ ! -s "$work/actions" ]
[ "$connect_intent" = 0 ]
fwmark_apply
fwmark_apply
[ "$(cat "$work/actions")" = "$(printf 'stop\nstart')" ]
[ ! -e "$NB_FWMARK_CLEAR" ]
# Reload may enable the init script without starting a manually disabled peer.
: > "$work/actions"
cp "$work/process" "$work/saved-process"
: > "$work/process"
touch "$work/disabled"
reload_service
[ ! -s "$work/actions" ]
[ -z "$(_nb_daemon_pid)" ]
mv "$work/saved-process" "$work/process"
rm "$work/disabled" "$work/disconnected"
connect_intent=1
fwmark_set 0x03000000

# Holding the real reload lock must reject requests with any wait budget.
mkdir -p /var/lock
cp "$src/luci-app-netbird/root/etc/init.d/netbird-settings" /etc/init.d/netbird-settings
chmod +x /etc/init.d/netbird-settings
: > "$work/actions"
(
	exec 9>/var/lock/procd_netbird-settings.lock
	flock 9
	for budget in 10 36 40; do
		(
			exec 9>&-
			rc=0
			NB_FWMARK_WAIT="$budget" NB_FWMARK_NONBLOCK=1 /etc/init.d/netbird-settings fwmark_set 0x02000000 || rc=$?
			echo "$rc" > "$work/lock-result"
		) &
		worker=$!
		for attempt in 1 2 3 4 5; do
			[ ! -f "$work/lock-result" ] || break
			command sleep 1
		done
		if [ ! -f "$work/lock-result" ]; then
			command kill "$worker"
			exit 1
		fi
		wait "$worker"
		[ "$(cat "$work/lock-result")" = 1 ]
		rm "$work/lock-result"
	done
)
check_unchanged 0x03000000

# A read error must not be interpreted as a compatible or an old version.
: > "$work/version-calls"
touch "$work/version-error"
rc=0
fwmark_set 0x02000000 || rc=$?
[ "$rc" = 6 ]
[ "$(wc -l < "$work/version-calls")" = 1 ]
[ "$(command uci -q get "$NB_FWMARK_OPTION")" = 0x03000000 ]
[ "$(fwmark_status)" = unknown ]
rm "$work/version-error"

# Keeping IPv4 while losing the existing IPv6 rule must trigger rollback.
touch "$work/lose-ipv6" "$work/version-once"
: > "$work/version-calls"
rc=0
fwmark_set 0x02000000 || rc=$?
[ "$rc" = 2 ]
[ "$(wc -l < "$work/version-calls")" = 1 ]
[ "$(command uci -q get "$NB_FWMARK_OPTION")" = 0x03000000 ]
[ "$(_fwmark_running "$(_nb_daemon_pid)")" = 0x03000000 ]
! command uci -q get "$NB_FWMARK_ROLLBACK"
rm "$work/version-once"

# IPv4-only devices need no IPv6 rule. The version need only answer once.
touch "$work/ipv4-only" "$work/version-once"
: > "$work/version-calls"
fwmark_set 0x02000000
[ "$(wc -l < "$work/version-calls")" = 1 ]
[ "$(command uci -q get "$NB_FWMARK_OPTION")" = 0x02000000 ]
rm "$work/ipv4-only" "$work/lose-ipv6" "$work/version-once"
fwmark_set 0x03000000

touch "$work/interrupt"
rc=0
fwmark_set 0x02000000 || rc=$?
[ "$rc" = 2 ]
[ "$(command uci -q get "$NB_FWMARK_OPTION")" = 0x03000000 ]
[ "$(fwmark_status)" = 'verified 0x03000000' ]
! command uci -q get "$NB_FWMARK_ROLLBACK"
rm "$work/interrupt"

# A failed apply must not report a successful rollback if the new rule remains.
rm -f "$work/attempted"
touch "$work/lose-ipv6" "$work/rollback-residue"
rc=0
fwmark_set 0x02000000 || rc=$?
[ "$rc" = 3 ]
[ "$(command uci -q get "$NB_FWMARK_ROLLBACK")" = 0x03000000 ]
[ "$(fwmark_status)" = unknown ]
rm "$work/lose-ipv6" "$work/rollback-residue"

# Recover a previous base from a failed rollback at boot.
start() {
	[ "$(fwmark_base)" = 0x03000000 ]
	! command uci -q get "$NB_FWMARK_ROLLBACK"
}
boot
[ "$(command uci -q get "$NB_FWMARK_OPTION")" = 0x03000000 ]
! command uci -q get "$NB_FWMARK_ROLLBACK"

# Kill a transaction after the candidate commit but before verification.
touch "$work/hold-verification"
fwmark_set 0x02000000 &
worker=$!
for attempt in 1 2 3 4 5; do
	[ ! -f "$work/verification-started" ] || break
	command sleep 1
done
[ -f "$work/verification-started" ]
[ "$(command uci -q get "$NB_FWMARK_OPTION")" = 0x02000000 ]
[ "$(command uci -q get "$NB_FWMARK_ROLLBACK")" = 0x03000000 ]
command kill -KILL "$worker"
wait "$worker" 2>/dev/null || true
# A reboot clears the volatile lock, while the UCI journal survives.
rm -f "$work/hold-verification"
_fwmark_unlock
boot
[ "$(command uci -q get "$NB_FWMARK_OPTION")" = 0x03000000 ]

echo 'Firewall mark validation, daemon environment and apply behavior passed.'
