#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run in disposable OpenWrt with NET_ADMIN: test-fwmark-rpc.sh patched-init src [stock-init].
set -eu
[ -f /.dockerenv ]

src="${2:-/src}"
cp -R "$src/luci-app-netbird/root/." /
chmod +x /etc/init.d/netbird-settings
mkdir -p /var/run/ubus /var/lock
ubusd &
bus_pid=$!
trap 'kill "$bus_pid" 2>/dev/null || true' EXIT
for attempt in 1 2 3 4 5; do
    ubus list >/dev/null 2>&1 && break
    sleep 1
done
rpcd &
rpc_pid=$!
trap 'kill "$rpc_pid" "$bus_pid" 2>/dev/null || true' EXIT
for attempt in 1 2 3 4 5; do
    ubus list luci.netbird >/dev/null 2>&1 && break
    sleep 1
done
check_setting() {
    actual="$(ubus call luci.netbird get_settings | jsonfilter -e "@.data.$1")"
    [ "$actual" = "$2" ] || {
        printf 'Expected %s=%s, got %s\n' "$1" "$2" "$actual" >&2
        exit 1
    }
}
uci set netbird.settings.fwmark_base=16777216
uci commit netbird
check_setting fwmark_status unknown
if [ "$#" -ge 3 ]; then
    cp "$3" /etc/init.d/netbird
    chmod +x /etc/init.d/netbird
    check_setting fwmark_status unsupported_init
fi
cp "$1" /etc/init.d/netbird
chmod +x /etc/init.d/netbird
[ "$(/etc/init.d/netbird fwmark_base)" = 0x01000000 ]
printf '#!/bin/sh\necho 0.82.0\n' > /usr/bin/netbird
chmod +x /usr/bin/netbird
check_setting fwmark_status pending

NB_FWMARK_BASE=0x01000000 sleep 60 &
mock_daemon=$!
cat > /tmp/mock-service.uc <<'EOF'
import * as ubus from 'ubus';
import * as uloop from 'uloop';
uloop.init();
let connection = ubus.connect();
let service = connection.publish('service', {
    list: { args: { name: '' }, call: function() {
        return { netbird: { instances: { instance1: { pid: int(getenv('TEST_PID')), running: true } } } };
    } }
});
if (!service) die(ubus.error());
uloop.run();
EOF
TEST_PID="$mock_daemon" ucode /tmp/mock-service.uc &
mock_service=$!
trap 'kill "$mock_service" "$mock_daemon" "$rpc_pid" "$bus_pid" 2>/dev/null || true' EXIT
for attempt in 1 2 3 4 5; do
    ubus list service >/dev/null 2>&1 && break
    sleep 1
done
check_setting fwmark_status running
check_setting fwmark_running_base 0x01000000
uci delete netbird.settings.fwmark_base
uci commit netbird
check_setting fwmark_status pending
check_setting fwmark_running_base 0x01000000
printf '%s\n' 'rpcd reports unsupported, pending and running mark states through get_settings.'
ip -4 rule add pref 105 fwmark 0x10000/0x10000 lookup 105
ip -6 rule add pref 106 fwmark 0x10000/0x10000 lookup 105
preview() { ubus call luci.netbird preview_fwmark_base "$1"; }
standard="$(preview '{"value":""}')"
[ "$(printf '%s\n' "$standard" | jsonfilter -e '@.data.first')" = 0x0001bd00 ]
[ "$(printf '%s\n' "$standard" | jsonfilter -e '@.data.last')" = 0x0001bdff ]
[ "$(printf '%s\n' "$standard" | jsonfilter -e '@.data.conflicts[*].priority' | sort)" = "$(printf '105\n106')" ]
custom="$(preview '{"value":"16777216"}')"
[ "$(printf '%s\n' "$custom" | jsonfilter -e '@.data.base')" = 0x01000000 ]
[ -z "$(printf '%s\n' "$custom" | jsonfilter -e '@.data.conflicts[*].priority')" ]
for value in 0x101 -1 0x100000000 '0x100; echo marker' 0; do
    result="$(ubus call luci.netbird set_fwmark_base "{\"value\":\"$value\"}")"
    [ "$(printf '%s\n' "$result" | jsonfilter -e '@.code')" = invalid_input ]
done
! uci -q get netbird.settings.fwmark_base
uci set netbird.runtime=state
uci set netbird.runtime.desired_connected=0
uci commit netbird
result="$(ubus call luci.netbird set_fwmark_base '{"value":"33554432"}')"
[ "$(printf '%s\n' "$result" | jsonfilter -e '@.data.result')" = saved ]
[ "$(uci -q get netbird.settings.fwmark_base)" = 0x02000000 ]
check_setting fwmark_status pending
check_setting fwmark_running_base 0x01000000
check_setting fwmark_configured_base 0x02000000
result="$(ubus call luci.netbird set_fwmark_base '{"value":"50331648","background":true}')"
[ "$(printf '%s\n' "$result" | jsonfilter -e '@.data.result')" = running ]
job="$(printf '%s\n' "$result" | jsonfilter -e '@.data.job')"
for attempt in 1 2 3 4 5; do
    result="$(ubus call luci.netbird get_fwmark_job "{\"job\":\"$job\"}")"
    [ "$(printf '%s\n' "$result" | jsonfilter -e '@.data.result')" = running ] || break
    sleep 1
done
[ "$(printf '%s\n' "$result" | jsonfilter -e '@.data.result')" = saved ]
check_setting fwmark_configured_base 0x03000000
check_setting fwmark_running_base 0x01000000
check_setting fwmark_status pending
# Invalid UCI state can be reported and corrected through the existing RPC.
uci set netbird.settings.fwmark_base=invalid-number
uci commit netbird
check_setting fwmark_status invalid
result="$(ubus call luci.netbird set_fwmark_base '{"value":"50331648"}')"
[ "$(printf '%s\n' "$result" | jsonfilter -e '@.data.result')" = saved ]

# An execution failure with valid stdout and a successful malformed response
# both fail before even a deferred write. Neither may look like an old init.
cat > /etc/init.d/netbird <<'EOF'
#!/bin/sh
[ "$1" = fwmark_base ] || { echo "$1" >> /tmp/unexpected-service-actions; exit 1; }
case "$(cat /tmp/fwmark-response)" in
    timeout) echo 0x03000000; exec sleep 6 ;;
    invalid) echo 0x030000ff ;;
esac
EOF
for mode in timeout invalid; do
    echo "$mode" > /tmp/fwmark-response
    result="$(ubus call luci.netbird set_fwmark_base '{"value":"33554432"}')"
    [ "$(printf '%s\n' "$result" | jsonfilter -e '@.code')" = fwmark_init_unknown ]
    check_setting fwmark_status unknown
    [ "$(uci -q get netbird.settings.fwmark_base)" = 0x03000000 ]
    ! uci -q get netbird.settings.fwmark_rollback
    [ ! -e /tmp/unexpected-service-actions ]
done

(
    exec 9>/var/lock/procd_netbird-settings.lock
    flock 9
    touch /tmp/reload-locked
    while [ -e /tmp/reload-locked ]; do sleep 1; done
) &
holder=$!
trap 'kill "$holder" "$mock_service" "$mock_daemon" "$rpc_pid" "$bus_pid" 2>/dev/null || true' EXIT
for attempt in 1 2 3 4 5; do
    [ ! -e /tmp/reload-locked ] || break
    sleep 1
done
[ -e /tmp/reload-locked ]
result="$(ubus call luci.netbird set_fwmark_base '{"value":"33554432","background":true}')"
[ "$(printf '%s\n' "$result" | jsonfilter -e '@.data.result')" = running ]
job="$(printf '%s\n' "$result" | jsonfilter -e '@.data.job')"
for attempt in 1 2 3 4 5; do
    result="$(ubus call luci.netbird get_fwmark_job "{\"job\":\"$job\"}")"
    [ "$(printf '%s\n' "$result" | jsonfilter -e '@.data.result')" = running ] || break
    sleep 1
done
[ "$(printf '%s\n' "$result" | jsonfilter -e '@.code')" = cli_error ]
rm /tmp/reload-locked
wait "$holder"
[ "$(uci -q get netbird.settings.fwmark_base)" = 0x03000000 ]
! uci -q get netbird.settings.fwmark_rollback
[ ! -e /tmp/unexpected-service-actions ]
echo 'rpcd validates, previews and saves marks, reports init read failures and rejects busy background writes.'
