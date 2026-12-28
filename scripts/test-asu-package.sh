#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run in a disposable OpenWrt rootfs with the locally built package as $1.
set -eu
[ -f /.dockerenv ]
file=/lib/upgrade/keep.d/luci-app-netbird
mkdir -p /var/lock /var/run/ubus
ubusd &
sleep 1
/sbin/procd -S >/tmp/procd.log 2>&1 &
sleep 1
printf '%s\n' /usr/share/netbird/ /etc/config/netbird /etc/example >>/etc/sysupgrade.conf
cp /etc/sysupgrade.conf /tmp/original
if command -v apk >/dev/null; then
	apk add --no-network --allow-untrusted "$1"
	apk info -L luci-app-netbird | grep -Fx "${file#/}"
else
	opkg install "$1"
	opkg files luci-app-netbird | grep -Fx "$file"
fi
cmp "$file" "/src/luci-app-netbird/root$file"
cmp /tmp/original /etc/sysupgrade.conf
if command -v apk >/dev/null; then
	apk del --no-network luci-app-netbird
else
	opkg remove luci-app-netbird
fi
[ ! -e "$file" ]
cmp /tmp/original /etc/sysupgrade.conf
echo 'Package ownership and removal passed'
