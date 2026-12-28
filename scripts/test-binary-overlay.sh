#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run in a disposable OpenWrt container with CAP_SYS_ADMIN and two tmpfs mounts:
# /lower-storage (96 MiB, executable) and /upper-storage (26 MiB, executable).
# Pass a native test ELF (larger than the upper filesystem) and its SHA-256 file.
set -eu
[ -f /.dockerenv ]
src="${3:-/src}"
bin=/usr/share/netbird/bin/netbird-release
mkdir -p /var/lock /lower-storage/bin /upper-storage/data /upper-storage/work /rom/usr/bin
cp -a /usr/bin/. /lower-storage/bin/
cp "$1" /lower-storage/bin/netbird
chmod 0755 /lower-storage/bin/netbird
cp -R "$src/luci-app-netbird/root/." /
mkdir -p "${bin%/*}" /tmp/overlay-fixtures
mkdir -p /lower-storage/clients /upper-storage/clients /upper-storage/client-work
cp "$1" /lower-storage/clients/netbird-release
chmod 0755 /lower-storage/clients/netbird-release
cp "$2" /lower-storage/clients/netbird-release.sha256
chmod 0600 /lower-storage/clients/netbird-release.sha256
mount -t overlay overlay -o lowerdir=/lower-storage/clients,upperdir=/upper-storage/clients,workdir=/upper-storage/client-work "${bin%/*}"
df -k /upper-storage

cat > /etc/init.d/netbird <<'SH'
#!/bin/sh /etc/rc.common
START=99
# The package starts /usr/bin/netbird.
start() { touch /tmp/netbird-was-started; }
SH
chmod 0755 /etc/init.d/netbird
cat > /tmp/overlay-fixtures/apk <<'SH'
#!/bin/sh
case "$1" in
	info)
		if [ "$3" = netbird-release-init ]; then
			[ -f /tmp/legacy-owner ] || exit 1
			echo etc/init.d/netbird
		fi
		echo usr/bin/netbird ;;
	audit) : ;;
esac
SH
cat > /tmp/overlay-fixtures/ubus <<'SH'
#!/bin/sh
if [ "$2" = service ] && [ "$3" = set ]; then
	printf '%s' "$4" >/tmp/managed-request
fi
echo '{}'
SH
cat > /tmp/overlay-fixtures/uclient-fetch <<'SH'
#!/bin/sh
echo '{"tag_name":"v0.90.0","assets":[{"name":"netbird_0.90.0_linux_amd64.tar.gz","size":4194304}]}'
SH
cat > /tmp/overlay-fixtures/sha256sum <<'SH'
#!/bin/sh
printf '%s\n' "$1" >> /tmp/netbird-hash-calls
exec /bin/busybox sha256sum "$@"
SH
chmod 0755 /tmp/overlay-fixtures/apk /tmp/overlay-fixtures/ubus /tmp/overlay-fixtures/uclient-fetch
chmod 0755 /tmp/overlay-fixtures/sha256sum
ln -s uclient-fetch /tmp/overlay-fixtures/curl
export PATH="/tmp/overlay-fixtures:$PATH"
export FIXTURE_HASH="$(cat "$2")"
mount -t overlay overlay -o lowerdir=/lower-storage/bin,upperdir=/upper-storage/data,workdir=/upper-storage/work /usr/bin
trap 'umount /rom/usr/bin 2>/dev/null || :; umount /usr/bin; umount /usr/share/netbird/bin' EXIT
[ -x /usr/bin/netbird ]
[ ! -e /upper-storage/data/netbird ]
cat > /tmp/check-overlay.uc <<'UC'
import { lstat, readfile, readlink, stat, writefile } from 'fs';
let rpc = loadfile('/usr/share/rpcd/ucode/netbird.uc')()['luci.netbird'];
function call(method, args) {
    return rpc[method].call({ args: args || {} });
}
function assert(cond, detail) {
    if (!cond) die(detail);
}
let checksum = getenv('FIXTURE_HASH');
let rom = getenv('FIXTURE_ROM') == '1';
let release = '/usr/share/netbird/bin/netbird-release';
let calls = '/tmp/netbird-hash-calls';
writefile(calls, '');
let info = call('get_binary_info', { checksum });
assert(info.ok && info.data.plans.release.status == 'ready', sprintf('%J', info));
assert(info.data.configured_source == (rom ? 'opkg' : '') && info.data.active_source == 'opkg',
    'Expected detection of the existing package without a configured source');
assert(info.data.release.installed && length(filter(split(readfile(calls), '\n'), path => path == release)) == 1,
    'Expected one release digest for both stored and supplied proofs');
writefile(calls, '');
let wrong = call('get_binary_info', { checksum: sprintf('%064d', 0) });
assert(wrong.ok && wrong.data.release.installed && wrong.data.plans.release.reason == 'unverified_binary',
    'An installed proof must not validate a mismatched supplied checksum');
assert(length(filter(split(readfile(calls), '\n'), path => path == release)) == 1,
    'Expected a fresh digest for the next request');
if (!rom && info.data.arch == 'amd64') {
    let details = call('get_binary_info', { check_remote: true });
    let download = details.data?.plans?.download;
    assert(download?.archive_bytes == 4194304 && download.binary_estimate == stat('/usr/bin/netbird').size,
        'Expected release metadata and a local ELF estimate');
}
let change = call('set_binary_source', { source: 'release', checksum });
assert(change.ok, sprintf('%J', change));
assert(!lstat('/upper-storage/data/netbird'), 'Package binary copied up');
let again = call('set_binary_source', { source: 'release' });
assert(again.ok && again.data.already, sprintf('%J', again));
let back = call('set_binary_source', { source: 'opkg' });
assert(back.ok, sprintf('%J', back));
UC
ucode /tmp/check-overlay.uc
mount --bind /lower-storage/bin /rom/usr/bin
/etc/init.d/netbird enable
FIXTURE_ROM=1 ucode /tmp/check-overlay.uc
/etc/init.d/netbird enabled
[ ! -e /upper-storage/data/netbird ]
[ ! -e "${bin%/*}/netbird-opkg" ]
[ "$(du -sk /upper-storage/data | cut -f1)" -lt 1024 ]
echo 'OverlayFS switches both ways without copying or replacing the package ELF.'

# Reuse a retained ELF without any package entry, init or WAN.
/etc/init.d/netbird disable
rm /usr/bin/netbird
ln -s "$bin" /usr/bin/netbird
touch /tmp/legacy-owner
/etc/init.d/netbird enable
ucode -e '
let rpc = loadfile("/usr/share/rpcd/ucode/netbird.uc")()["luci.netbird"];
let r = rpc.set_binary_source.call({ args: { source: "release" } });
if (!r.ok) die(sprintf("%J", r));
'
! /etc/init.d/netbird enabled
/etc/init.d/netbird-managed enabled
[ "$(readlink /usr/bin/netbird)" = "$bin" ]
/etc/init.d/netbird-managed disable
rm /usr/bin/netbird /etc/init.d/netbird /tmp/legacy-owner
uci delete netbird_bin.binary.binary_source
uci commit netbird_bin
ucode -e '
import { stat } from "fs";
let rpc = loadfile("/usr/share/rpcd/ucode/netbird.uc")()["luci.netbird"];
let path = "/usr/share/netbird/bin/netbird-release";
let before = stat(path);
let info = rpc.get_binary_info.call({});
if (!info.ok || info.data.configured_source || info.data.active_source)
    die("Unexpected active client");
let result = rpc.set_binary_source.call({ args: { source: "release", checksum: getenv("FIXTURE_HASH") } });
if (!result.ok || stat(path).inode != before.inode || stat("/usr/bin/netbird"))
    die(sprintf("%J", result));
'
[ ! -e /upper-storage/clients/netbird-release ]
df -k /upper-storage
echo 'Standalone reuse preserved the ELF inode.'
[ ! -e /tmp/managed-request ]
NB_ENABLE_MANAGED=1 /etc/init.d/netbird-managed enable
/etc/init.d/netbird-managed boot
[ "$(jsonfilter -i /tmp/managed-request -e '@.name')" = netbird-managed ]
[ "$(jsonfilter -i /tmp/managed-request -e '@.instances.*.command[0]')" = "$bin" ]
[ "$(jsonfilter -i /tmp/managed-request -e '@.instances.*.command[1]')" = service ]
echo 'Managed procd boot uses the verified client directly.'
# Simulate a crash after the autostart fence and rename, with a missing snapshot.
# Boot must leave the package disabled and the journal available for repair.
mkdir -m 700 "${bin%/*}/.netbird-stage.Fault1"
touch "${bin%/*}/.netbird-stage.Fault1/.managed"
/etc/init.d/netbird-managed disable
cat > "${bin%/*}/.transaction" <<'JSON'
{"work":"/usr/share/netbird/bin/.netbird-stage.Fault1","target":"/usr/share/netbird/bin/netbird-release","previous":true,"autostart":true}
JSON
chmod 0600 "${bin%/*}/.transaction"
sh /etc/rc.common /etc/init.d/netbird-settings boot >/dev/null 2>&1 || :
! /etc/init.d/netbird-managed enabled
[ -f "${bin%/*}/.transaction" ]
[ ! -e /tmp/netbird-was-started ]
echo 'Boot left an unrecoverable candidate fenced.'
