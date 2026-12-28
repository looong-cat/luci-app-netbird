#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run offline in a disposable OpenWrt container with the stock netbird package
# and ucode-mod-uloop installed. Pass a test ELF and its independent SHA-256 file.
set -eu
[ -f /.dockerenv ]
src="${3:-/src}"
bin=/usr/share/netbird/bin/netbird-release
mkdir -p /var/run/ubus /var/lock "${bin%/*}" /tmp/low-flash-bin
cp -R "$src/luci-app-netbird/root/." /
cp "$1" "$bin"
chmod 0755 "$bin"
cp "$2" /tmp/client.sha
cat > /tmp/low-flash-bin/df <<'SH'
#!/bin/sh
case "$2" in
    /usr/bin|/usr/share/netbird/bin) printf 'fixture 65536 0 65536 0%% /\n' ;;
    *) exec /bin/df "$@" ;;
esac
SH
chmod +x /tmp/low-flash-bin/df
export PATH="/tmp/low-flash-bin:$PATH"

ubusd &
bus=$!
trap 'kill "$bus" 2>/dev/null || true' EXIT
for i in 1 2 3 4 5; do
    ubus list >/dev/null 2>&1 && break
    sleep 1
done
cat > /tmp/mock-service.uc <<'UC'
import * as ubus from 'ubus';
import * as uloop from 'uloop';
import { readfile } from 'fs';
uloop.init();
let connection = ubus.connect();
let service = connection.publish('service', {
    list: { args: { name: '' }, call: function(req) {
        if (req.args.name != 'netbird-managed') return {};
        let pid = int(readfile('/tmp/netbird-test.pid') || 0);
        return pid ? { 'netbird-managed': { instances: { main: { pid, running: true } } } } : {};
    } }
});
if (!service) die(ubus.error());
uloop.run();
UC
ucode /tmp/mock-service.uc &
mock=$!
trap 'kill "$mock" "$bus" 2>/dev/null || true' EXIT
for i in 1 2 3 4 5; do
    ubus list service >/dev/null 2>&1 && break
    sleep 1
done
if ! command -v apk >/dev/null; then
    # The stock ipk lacks a file manifest. Pass a digest from the package
    # fixture rather than deriving trust from the installed executable.
    [ -n "${4:-}" ]
    export FIXTURE_PACKAGE_HASH="$(cat "$4")"
    ucode -e '
let rpc = loadfile("/usr/share/rpcd/ucode/netbird.uc")()["luci.netbird"];
let info = rpc.get_binary_info.call({});
if (!info.ok || info.data.binary_path.integrity != "owned_unverified")
    die(sprintf("%J", info));
let r = rpc.set_binary_source.call({ args: { source: "opkg", checksum: getenv("FIXTURE_PACKAGE_HASH") } });
if (!r.ok || !r.data.already) die(sprintf("%J", r));
'
fi
uci set netbird.runtime=state
uci set netbird.runtime.desired_connected=0
uci commit netbird
printf '\000\000' | dd of="$bin" bs=1 seek=18 conv=notrunc 2>/dev/null
sha256sum "$bin" | cut -d' ' -f1 > /tmp/wrong-architecture.sha
ucode -e '
import { readfile } from "fs";
let rpc = loadfile("/usr/share/rpcd/ucode/netbird.uc")()["luci.netbird"];
let r = rpc.set_binary_source.call({ args: { source: "release", checksum: trim(readfile("/tmp/wrong-architecture.sha")) } });
if (r.ok) die("Accepted an ELF for the wrong architecture");
'
cp "$1" "$bin"
chmod 0755 "$bin"
ln "$bin" "${bin%/*}/.original-test"
cat > /tmp/reuse.uc <<'UC'
import { readfile, realpath, stat } from 'fs';
let rpc = loadfile('/usr/share/rpcd/ucode/netbird.uc')()['luci.netbird'];
function call(method, args) {
    return rpc[method].call({ args: args || {} });
}
function assert(cond, detail) {
    if (!cond) die(detail);
}
let checksum = trim(readfile('/tmp/client.sha'));
let info = call('get_binary_info');
assert(info.ok && info.data.plans.release.reason == 'unverified_binary', sprintf('%J', info));
assert(info.data.binary_path.owner == 'netbird', 'Package must own the command path');
let trial = call('get_binary_info', { checksum });
assert(trial.ok && trial.data.plans.release.status == 'ready', sprintf('%J', trial));
let old = stat('/usr/share/netbird/bin/.original-test');
let select = call('set_binary_source', { source: 'release', checksum });
assert(select.ok, sprintf('%J', select));
assert(realpath('/usr/bin/netbird') == '/usr/bin/netbird', 'Package path changed');
let current = stat('/usr/share/netbird/bin/netbird-release');
assert(old.inode == current.inode && old.dev.minor == current.dev.minor, 'No ELF copy');
let entries = call('get_binary_info');
assert(entries.ok && entries.data.plans.release.action == 'noop', sprintf('%J', entries));
UC
ucode /tmp/reuse.uc
"$bin" hold &
daemon=$!
trap 'kill "$daemon" "$mock" "$bus" 2>/dev/null || true' EXIT
printf '%s\n' "$daemon" > /tmp/netbird-test.pid
ucode -e '
let rpc = loadfile("/usr/share/rpcd/ucode/netbird.uc")()["luci.netbird"];
let r = rpc.set_binary_source.call({ args: { source: "release" } });
if (!r.ok || !r.data.already) die(sprintf("%J", r));
'
kill -0 "$daemon"
kill "$daemon"
wait "$daemon" || :
rm /tmp/netbird-test.pid
ucode -e '
let rpc = loadfile("/usr/share/rpcd/ucode/netbird.uc")()["luci.netbird"];
let r = rpc.set_binary_source.call({ args: { source: "opkg" } });
if (!r.ok) die(sprintf("%J", r));
'
[ "$(readlink -f /usr/bin/netbird)" = /usr/bin/netbird ]
[ ! -e /usr/share/netbird/bin/.transaction ]
[ ! -d /tmp/nb-binop.lock ]
[ "$(uci -q get netbird.runtime.desired_connected)" = 0 ]
# Simulate power loss after saving the candidate selection.
uci set netbird_bin.binary.binary_source=release
uci commit netbird_bin
cat > /usr/share/netbird/bin/.transaction <<'JSON'
{"provider":true,"old":"/usr/bin/netbird","next":"/usr/share/netbird/bin/netbird-release","stock":false,"managed":false,"source":"opkg","restart":false}
JSON
chmod 0600 /usr/share/netbird/bin/.transaction
sh /etc/rc.common /etc/init.d/netbird-settings boot >/dev/null 2>&1 || :
[ "$(uci get netbird_bin.binary.binary_source)" = opkg ]
[ ! -e /usr/share/netbird/bin/.transaction ]
rm /usr/bin/netbird
ln -s /missing/user-target /usr/bin/netbird
ucode -e '
let rpc = loadfile("/usr/share/rpcd/ucode/netbird.uc")()["luci.netbird"];
let r = rpc.set_binary_source.call({ args: { source: "release" } });
if (r.ok) die("Overwrote an unknown link");
'
[ "$(readlink /usr/bin/netbird)" = /missing/user-target ]
