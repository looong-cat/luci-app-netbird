#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Disposable OpenWrt 25.12 container with a native NetBird APK.
set -eu
[ -f /.dockerenv ]
cp -R /src/luci-app-netbird/root/. /
mkdir -p /var/run/ubus /var/lock /tmp/pkg /usr/share/netbird/bin /dev/net
ubusd &
sleep 1
/sbin/procd -S >/tmp/procd-test.log 2>&1 &
sleep 1
# Only service ownership is tested. No tunnel is established.
touch /dev/net/tun
apk add --no-network --virtual kmod-wireguard >/tmp/kmod.log 2>&1
cd /tmp/pkg
apk extract --allow-untrusted "$1" >/dev/null
bin=/usr/share/netbird/bin/netbird-release
cp usr/bin/netbird "$bin"
sha256sum "$bin" | cut -d' ' -f1 >"$bin.sha256"
uci set netbird_bin.binary.binary_source=release
uci set netbird.runtime.desired_connected=1
uci commit
init=/etc/init.d/netbird-managed
NB_ENABLE_MANAGED=1 "$init" enable
"$init" start
sleep 2
apk add --allow-untrusted --no-network "$1" >/tmp/install.log 2>&1
sleep 3
stock=/etc/init.d/netbird
"$stock" enabled
"$init" enabled
service_pids() {
    local data
    data=$(ubus -t 2 call service list) || return 1
    printf '%s' "$data" | ucode -e '
        import * as fs from "fs";
        let services = json(fs.stdin.read("all"));
        for (let name in ["netbird", "netbird-managed"])
            for (let key, instance in (services[name]?.instances || {}))
                if (instance.pid) print(instance.pid, "\n");
    '
}

stop_and_wait() {
    local pids current service old remaining=7
    pids=$(service_pids)
    for service in "$@"; do "$service" stop; done
    # procd can drop the instance before its five-second TERM grace period ends.
    while :; do
        current=$(service_pids)
        for old in $pids; do
            if kill -0 "$old" 2>/dev/null; then current="$current $old"; fi
        done
        [ -n "$current" ] || return 0
        [ "$remaining" -gt 0 ] || { echo "NetBird stop timed out (PID $current)" >&2; return 1; }
        remaining=$((remaining - 1))
        sleep 1
    done
}

# Reproduce the stock-first boot order with both startup links present.
stop_and_wait "$stock" "$init"
"$stock" boot
sleep 2
"$init" boot
repair() {
ucode -e '
let rpc = loadfile("/usr/share/rpcd/ucode/netbird.uc")()["luci.netbird"];
let info = rpc.get_binary_info.call({args:{check_remote:false}});
if (!info.ok) die(info.code + " " + info.message);
let plan = info.data?.plans?.release;
printf("%s %s %s\n", info.data?.binary_path?.state, plan?.status, plan?.reason);
if (!plan?.repair || plan.status != "ready") die("Missing repair plan");
if (rpc.set_binary_source.call({args:{source:"release"}}).ok) die("Missing confirmation");
let r = rpc.set_binary_source.call({args:{source:"release",repair:true}});
if (!r.ok) die(r.code + " " + r.message);
'
"$init" enabled
if "$stock" enabled; then exit 1; fi
[ "${1:-}" != stopped ] || return 0
pid=$(ubus call service list '{"name":"netbird-managed"}' | jsonfilter -e '@.*.instances.*.pid')
[ "$(readlink "/proc/$pid/exe")" = "$bin" ]
}
repair
before=$pid
"$stock" enable
repair
[ "$before" = "$pid" ]
echo 'Only managed autostart remains'
"$stock" enable
uci set netbird.runtime.desired_connected=0
uci commit netbird
stop_and_wait "$init"
assert_stopped() {
    [ "$(uci get netbird.runtime.desired_connected)" = 0 ]
    local current
    current=$(service_pids)
    [ -z "$current" ]
}
assert_stopped
repair stopped
assert_stopped
"$init" boot
sleep 1
assert_stopped
echo 'Autostart repaired while disconnected'
"$stock" enable
echo '# locally modified' >>"$stock"
ucode -e '
let rpc = loadfile("/usr/share/rpcd/ucode/netbird.uc")()["luci.netbird"];
let r = rpc.get_binary_info.call({args:{check_remote:false}});
if (!r.ok || r.data.plans.release.repair) die("Unexpected repair for modified launcher");
'
