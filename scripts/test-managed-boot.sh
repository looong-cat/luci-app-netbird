#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run offline in disposable OpenWrt with a native NetBird executable as $1.
set -eu
[ -f /.dockerenv ]
cp -R /src/luci-app-netbird/root/. /
dir=/usr/share/netbird/bin
bin=$dir/netbird-release
init=/etc/init.d/netbird-managed
mkdir -p /var/run/ubus /var/lock "$dir"
ubusd &
sleep 1
/sbin/procd -S >/tmp/procd-test.log 2>&1 &
sleep 1
cp "$1" "$bin"
chmod 755 "$bin"
sha256sum "$bin" | cut -d' ' -f1 >"$bin.sha256"
uci set netbird_bin.binary.binary_source=release
uci commit netbird_bin
for value in 16777216 0X01000000 0x01000000; do
	uci set netbird.settings.fwmark_base="$value"
	[ "$("$init" fwmark_base)" = 0x01000000 ]
done
for value in 0 0x101 -1 0x100000000 '1; false'; do
	uci set netbird.settings.fwmark_base="$value"
	[ "$("$init" fwmark_base)" = invalid ]
done
uci delete netbird.settings.fwmark_base
uci set netbird.runtime.desired_connected=1
uci commit netbird
pid() {
	ubus call service list '{"name":"netbird-managed"}' | jsonfilter -e '@.*.instances.*.pid' || :
}
journal() {
	work=$dir/.netbird-stage.Boot01
	mkdir -m 700 "$work"
	touch "$work/.managed" "$work/finished"
	echo '{"work":"/usr/share/netbird/bin/.netbird-stage.Boot01","target":"/usr/share/netbird/bin/netbird-release","autostart":true,"restart":true,"management":true}' >"$dir/.transaction"
	chmod 600 "$dir/.transaction"
}
journal
[ ! -L /etc/rc.d/S99netbird-managed ]
/etc/init.d/netbird-settings boot
[ ! -e "$dir/.transaction" ]
"$init" enabled
first=$(pid)
[ -n "$first" ] && [ "$(readlink /proc/$first/exe)" = "$bin" ] || exit 1
/etc/init.d/netbird-settings boot
"$init" boot
[ "$(pid)" = "$first" ]
echo "Recovered the missing startup slot and preserved PID $first"
mkdir /tmp/check-bin
cat >/tmp/check-bin/sha256sum <<'EOF'
#!/bin/sh
echo checked >>/tmp/digest-count
exec /bin/busybox sha256sum "$@"
EOF
chmod +x /tmp/check-bin/sha256sum
PATH="/tmp/check-bin:$PATH" PID="$first" ucode -e '
import { writefile, readfile } from "fs";
let paths = loadfile("/usr/share/rpcd/ucode/lib/paths.uc")();
let key = paths.running_binary(getenv("PID"), "");
if (!key || paths.running_binary(getenv("PID"), split(key, ":")[1]) != key)
    die("Watchdog could not reuse verification");
let proof = paths.selected_path() + ".sha256";
let hash = readfile(proof);
writefile(proof, sprintf("%064d", 0));
if (paths.running_binary(getenv("PID"), split(key, ":")[1]))
    die("Changed receipt reused cached verification");
writefile(proof, hash);
'
[ "$(wc -l </tmp/digest-count)" = 2 ]
# Check that a retained default profile is present without reading its contents.
[ -s /etc/netbird/config.json ] || [ -s /root/.config/netbird/default.json ] || [ -s /root/.config/netbird/config.json ] || exit 1
"$init" stop
"$init" disable
sleep 2
uci set netbird.runtime.desired_connected=0
uci commit netbird
journal
/etc/init.d/netbird-settings boot
[ ! -e "$dir/.transaction" ]
"$init" boot
/etc/init.d/netbird-settings reload
[ -z "$(pid)" ]
[ -e /etc/netbird-settings.pending ]
echo 'Manual disconnect survived recovery, boot and reload'

"$init" enabled
lists=/usr/lib/opkg/info
[ ! -d /lib/apk/packages ] || lists=/lib/apk/packages
echo "$init" >"$lists/test-managed.list"
PKG_UPGRADE=1 sh -c '. /lib/functions.sh; default_postinst test-managed.postinst'
sleep 1
[ -z "$(pid)" ] || { echo 'Upgrade started a disconnected client'; exit 1; }
ucode -e '
let rpc = loadfile("/usr/share/rpcd/ucode/netbird.uc")()["luci.netbird"];
let r = rpc.do_enable_and_start.call({args:{}});
if (!r.ok) die(r.code);
'
[ -n "$(pid)" ]
[ "$(readlink "/proc/$(pid)/exe")" = "$bin" ]
echo 'Upgrade preserved disconnect and explicit LuCI start succeeded'
