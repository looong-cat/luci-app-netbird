#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Exercise watchdog scheduling without contacting a remote host.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sed -n '/^_asu_retry() {/,/^}/p' luci-app-netbird/root/usr/share/netbird/netbird-autoreconnect.sh |
	sed "s|/var/run/netbird-asu|$tmp/state|g" >"$tmp/retry"
. "$tmp/retry"
echo waiting >"$tmp/state"
_desired() { echo "$want"; }
uci() { echo 1; }
date() { echo "$clock"; }
_asu_route() { [ "$route" = 1 ]; }
nb_run_bounded() { [ "$dns" = 1 ]; }
ucode() { echo called >>"$tmp/calls"; }
tick() {
	asu_worker=''
	_asu_retry
	if [ -n "$asu_worker" ]; then wait "$asu_worker"; fi
}
want=1 clock=0 route=0 dns=0
tick
clock=1800000000
tick
route=1
tick
dns=1 want=0
tick
[ ! -e "$tmp/calls" ]
want=1
tick
echo download >"$tmp/state"
tick
tick
tick
[ "$(wc -l <"$tmp/calls")" = 3 ]
echo 'Deferred WAN, DNS, clock, disconnect and retry limit passed'
