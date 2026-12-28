// SPDX-License-Identifier: Apache-2.0
import * as fs from 'fs';
import * as uci from 'uci';
let asu = loadfile('/usr/share/rpcd/ucode/lib/asu.uc')();
let info = asu.inventory();
let paths = info.layout == 'config' ? { config: '/etc/netbird/config.json' } : { state_dir: '/root/.config/netbird' };
let files = fs.readfile('/tmp/after.list');
let version = uci.cursor().get('netbird_bin', 'binary', 'profile_version');
let manifest = 'base-files - 1\nnetbird - ' + version + '-r1\nluci-app-netbird - 1\n';
let result = asu.check(paths, files, manifest);
if (result.identity != 'confirmed' || result.incomplete || result.image != 'unknown' || result.source != 'unknown')
    die('A package list cannot confirm the launcher or source');
if (asu.check(paths, files, 'base-files - 1\nluci-app-netbird - 1').image != 'missing')
    die('Missing image package ignored');
if (asu.check(paths, files, 'netbird - ' + version).image != 'unknown' ||
    asu.check(paths, files, 'netbird - 0.1.0').image != 'older' ||
    asu.check(paths, files, 'netbird-release-init - 1').image != 'missing' ||
    asu.check(paths, '', '').identity != 'missing')
    die('Unexpected manifest or archive verdict');
print('Archive and manifest checks passed\n');
if (asu.check({config:'/custom/location'}, files, '').identity != 'layout')
    die('Unknown profile location reported as protected');
let rpc = loadfile('/usr/share/rpcd/ucode/netbird.uc')()['luci.netbird'];
let check = rpc.get_binary_info.call({ args: { check_upgrade: true, manifest: 'netbird - ' + version } });
if (!check.ok || check.data.upgrade.identity != 'confirmed' || check.data.upgrade.image != 'unknown')
    die('Local upgrade check failed');
