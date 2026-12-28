#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run only in an offline OpenWrt disposable container. $1 is a native package.
set -eu
[ -f /.dockerenv ]
umask 077
mkdir -p /var/run/ubus /var/lock /tmp/client /tmp/image
ubusd &
sleep 1
/sbin/procd -S >/tmp/procd.log 2>&1 &
sleep 1
cd /tmp/client
if command -v apk >/dev/null; then
	apk extract --allow-untrusted "$1" >/dev/null
	dir=/root/.config/netbird
else
	tar -xzOf "$1" ./data.tar.gz | tar -xz
	dir=/etc/netbird
fi
root=/src/luci-app-netbird/root
cp -R "$root/etc/config/." /etc/config/
uci set netbird_bin.binary.binary_source=release
uci set netbird.runtime.desired_connected=1
uci commit
mkdir -p "$dir"
# Generate an ephemeral offline profile. No authentication or key output.
if [ "$dir" = /etc/netbird ]; then
	export NB_CONFIG="$dir/config.json"
else
	export NB_STATE_DIR="$dir"
fi
./usr/bin/netbird service run >/tmp/daemon.log 2>&1 &
daemon=$!
sleep 3
unset NB_STATE_DIR NB_CONFIG
kill "$daemon"
wait "$daemon" || :
profile="$dir/config.json"
[ -s "$profile" ] || profile="$dir/default.json"
[ -s "$profile" ]
chmod 600 "$profile"
if [ "$dir" != /etc/netbird ]; then
	mkdir -p "$dir/root" "$dir/profiles.v1"
	cp "$profile" "$dir/root/work.json"
	cp "$profile" "$dir/profiles.v1/0123456789abcdef0123456789abcdef.json"
	echo '{"name":"work","username":"root"}' >"$dir/active_profile.json"
	echo work >"$dir/active_profile.txt"
fi
touch "$dir/state.json" "$dir/debug.log"
echo '/etc/example' >>/etc/sysupgrade.conf
cp /etc/sysupgrade.conf /tmp/original
sysupgrade -l >/tmp/before.list
sysupgrade -b /tmp/before.tar.gz
if grep -qxF "$profile" /tmp/before.list; then exit 1; fi
cp -R "$root/." /
uci set netbird_bin.binary.binary_source=release
uci set netbird.runtime.desired_connected=1
uci commit
bin=/usr/share/netbird/bin/netbird-release
mkdir -p "${bin%/*}"
cp usr/bin/netbird "$bin"
sha256sum "$bin" | cut -d' ' -f1 >"$bin.sha256"
for n in 1 2; do
	sh /etc/uci-defaults/99-luci-app-netbird
	cmp /tmp/original /etc/sysupgrade.conf
done
/etc/init.d/luci-netbird-watchdog stop || :
uci set netbird.runtime.desired_connected=1
uci commit netbird
init=/etc/init.d/netbird-managed
NB_ENABLE_MANAGED=1 "$init" enable
"$init" start
sleep 3
NB_ASU_RECORD=1 ucode -e '
let result = loadfile("/usr/share/rpcd/ucode/netbird.uc")();
if (!result.ok) die("Version recording failed");
'
"$init" stop
sysupgrade -l >/tmp/after.list
sysupgrade -b /tmp/after.tar.gz
tar tzf /tmp/after.tar.gz >/tmp/members
if grep -E 'usr/(share/netbird|bin/netbird)|etc/init.d/netbird|netbird/(state.json|debug.log)' /tmp/members; then exit 1; fi
tar xzf /tmp/after.tar.gz -C /tmp/image
for file in "$profile" /etc/config/netbird /etc/config/netbird_bin "$dir"/active_profile.* "$dir"/root/*.json "$dir"/profiles.v1/*.json; do
	[ -f "$file" ] || continue
	[ "$(grep -cxF "$file" /tmp/after.list)" = 1 ]
	[ "$(grep -cxF "${file#/}" /tmp/members)" = 1 ]
	cmp "$file" "/tmp/image$file"
	FILE="$file" ucode -e '
	import * as fs from "fs";
	let f = getenv("FILE"), a = fs.lstat(f), b = fs.lstat("/tmp/image" + f);
	if (!a || !b || a.type != b.type || a.uid != b.uid || a.gid != b.gid || a.mode != b.mode)
		die("Archive metadata mismatch");
	'
done
wc -c /tmp/*.tar.gz
ucode /src/scripts/test-asu.uc
if [ "$dir" != /etc/netbird ]; then
	echo '{' >"$dir/root/unused.json"
	ucode -e '
	let rpc = loadfile("/usr/share/rpcd/ucode/netbird.uc")()["luci.netbird"];
	let r = rpc.get_binary_info.call({args:{check_upgrade:true}});
	if (!r.ok || !r.data.upgrade.incomplete || r.data.upgrade.identity != "confirmed")
		die("Inactive profile not isolated");
	'
	/etc/init.d/netbird-settings boot
	"$init" enabled
	[ ! -e /var/run/netbird-asu ]
	"$init" disable
	NB_ASU_PREPARE=1 ucode -e 'loadfile("/usr/share/rpcd/ucode/netbird.uc")();'
	"$init" enabled
	[ "$(cat /var/run/netbird-asu)" = ready ]
fi
# Emulate clean package files. Never reuse the previous managed executable.
mv "$bin" /tmp/original-client
mv "$bin.sha256" /tmp/original-proof
if command -v apk >/dev/null; then
	apk add --no-network --virtual kmod-wireguard >/tmp/kmod.log 2>&1
	apk add --no-network --allow-untrusted "$1" >/tmp/install.log 2>&1
else
	printf "\nPackage: kmod-wireguard\nVersion: 1\nArchitecture: all\nStatus: install ok installed\n\n" >>/usr/lib/opkg/status
	opkg --force-depends install "$1" >/tmp/install.log 2>&1
	mkdir -p /rom/usr/bin
	cp /usr/bin/netbird /rom/usr/bin/netbird
fi
/etc/init.d/netbird stop
sleep 4
cp -a /tmp/image/etc/config/netbird* /etc/config/
mv "$dir" /tmp/pre-upgrade
mkdir -p "$dir"
cp -a "/tmp/image$dir/." "$dir/"
prepare() {
	[ -n "$(uci get netbird_bin.binary.profile_version)" ]
	NB_ASU_PREPARE=1 ucode -e '
	let r = loadfile("/usr/share/rpcd/ucode/netbird.uc")();
	if (!r.ok) die("Preparation failed");
	'
}
prepare
[ "$(cat /var/run/netbird-asu)" = waiting ]
[ "$(uci get netbird_bin.binary.binary_source)" = release ]
[ ! -L /usr/bin/netbird ]
/etc/init.d/netbird enabled
/etc/init.d/netbird disable
/etc/init.d/netbird-settings boot
sleep 3
pid=$(ubus call service list '{"name":"netbird"}' | jsonfilter -e '@.*.instances.*.pid')
[ "$(readlink "/proc/$pid/exe")" = /usr/bin/netbird ]
prepare
/etc/init.d/netbird-settings boot
[ "$(ubus call service list '{"name":"netbird"}' | jsonfilter -e '@.*.instances.*.pid')" = "$pid" ]
[ ! -e "$bin" ]
if [ "$dir" != /etc/netbird ]; then
	cmp "$dir/active_profile.json" "/tmp/image$dir/active_profile.json"
	active="$dir/root/work.json"
else
	active="$profile"
fi
FILE="$active" ucode -e '
import * as fs from "fs";
let path = getenv("FILE");
let saved = json(fs.readfile("/tmp/image" + path));
let current = json(fs.readfile(path));
if (!current.PrivateKey || current.PrivateKey != saved.PrivateKey || current.SSHKey != saved.SSHKey)
	die("Peer identity changed");
'
/etc/init.d/netbird stop
sleep 4
uci set netbird.runtime.desired_connected=0
uci commit netbird
prepare
[ "$(cat /var/run/netbird-asu)" = disabled ]
if /etc/init.d/netbird enabled; then exit 1; fi
uci set netbird.runtime.desired_connected=1
uci set netbird.settings.fwmark_base=16777216
uci commit netbird
prepare
if /etc/init.d/netbird enabled; then exit 1; fi
echo '{' >"$active"
prepare
[ "$(cat /var/run/netbird-asu)" = profile ]
echo 'Offline fallback, disconnect, mark and invalid profile checks passed'

cp -p "/tmp/image$active" "$active"
uci delete netbird_bin.binary.profile_version
uci delete netbird_bin.binary.profile_layout
uci set netbird.settings.fwmark_base=0x01000000
uci commit
for phase in defaults boot; do
	/etc/init.d/netbird enable
	if [ "$phase" = defaults ]; then
		NB_ASU_PREPARE=1 ucode -e '
		let r = loadfile("/usr/share/rpcd/ucode/netbird.uc")();
		if (!r.ok) die("Legacy mark check failed");
		'
	else
		/etc/init.d/netbird-settings boot
	fi
	if /etc/init.d/netbird enabled; then
		echo "Incompatible stock service still enabled after $phase" >&2
		exit 1
	fi
	[ "$(uci get netbird_bin.binary.binary_source)" = release ]
	[ "$(uci get netbird.runtime.desired_connected)" = 1 ]
	[ "$(uci get netbird.settings.fwmark_base)" = 0x01000000 ]
	ucode -e '
	let probe = loadfile("/usr/share/rpcd/ucode/lib/netbird_cli.uc")().probe_running_via_ubus();
	if (probe.error || probe.running) die("Unexpected NetBird service state");
	'
done
echo 'Legacy fwmark blocked incompatible stock autostart'
uci delete netbird.settings.fwmark_base
uci commit
for intent in desired_connected service_enabled; do
	uci set netbird.runtime.desired_connected=1
	uci set netbird.settings.service_enabled=1
	case "$intent" in
		desired_connected) uci set netbird.runtime.desired_connected=0 ;;
		service_enabled) uci set netbird.settings.service_enabled=0 ;;
	esac
	uci commit netbird
	/etc/init.d/netbird enable
	NB_ENABLE_MANAGED=1 "$init" enable
	/etc/init.d/netbird-settings boot
	[ "$(cat /var/run/netbird-asu)" = disabled ]
	if /etc/init.d/netbird enabled; then exit 1; fi
	if [ "$intent" = service_enabled ] && "$init" enabled; then exit 1; fi
	"$init" boot
	ucode -e '
	let probe = loadfile("/usr/share/rpcd/ucode/lib/netbird_cli.uc")().probe_running_via_ubus();
	if (probe.error || probe.running) die("Unexpected NetBird service state");
	'
done
echo 'Legacy disconnect and disabled service passed'
