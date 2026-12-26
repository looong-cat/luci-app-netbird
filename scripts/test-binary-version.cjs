#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { execFileSync } = require('node:child_process');
const root = require('node:path').join(__dirname, '../luci-app-netbird/root/usr/share/rpcd/ucode/netbird.uc');
const backend = fs.readFileSync(root, 'utf8');
const verify = backend.match(/^function _binary_started\([^\n]*\) \{[\s\S]*?^\}/m)?.[0];
assert(verify);
const source = `
let test = {}, calls = 0;
let binary_fs = { realpath: path => '/verified/netbird' };
function _service(verb) { return true; }
function _local_daemon() { return '/proc/123/exe'; }
function _same_inode(a, b) { return test.inode; }
function _management(bin) { return true; }
function fetch_status_json(path) { return { ok: true, data: { daemonVersion: test.reported } }; }
function _file_version(path) { calls++; return test.fallback; }
function system(cmd) {}
` + verify + `
for (let t in [
    { inode: true, reported: '0.86.0', fallback: null, want: true, probes: 0 },
    { inode: true, reported: null, fallback: '0.86.0', want: true, probes: 1 },
    { inode: true, reported: null, fallback: '', want: false, probes: 10 },
    { inode: true, reported: '0.85.0', fallback: '0.86.0', want: false, probes: 0 },
    { inode: false, reported: null, fallback: '0.86.0', want: false, probes: 0 }
]) {
    test = t;
    calls = 0;
    let result = _binary_started('/usr/bin/netbird', '0.86.0', true, false);
    if (result !== t.want || calls !== t.probes)
        die(sprintf('%J', { t, result, calls }));
}
print('Daemon version must match; fallback requires the verified inode.\\n');
`;
process.stdout.write(execFileSync('ucode', ['-e', source], { encoding: 'utf8' }));

// Run the provider transaction with a stopped, disconnected or connected client.
// The simulated service rejects a start if another process owns the profile.
const transaction = ['_set_enabled', '_restore_provider', '_switch_provider'].map(name => {
	const body = backend.match(new RegExp('^function ' + name + '\\([^\\n]*\\) \\{[\\s\\S]*?^\\}', 'm'));
	assert(body, name);
	return body[0];
}).join('\n');
const providers = `
const _NB_OPKG_BIN = '/usr/bin/netbird', _NB_REL_BIN = '/usr/share/netbird/bin/netbird-release';
const _NB_REL_DIR = '/usr/share/netbird/bin', _NB_JOURNAL = 'journal';
const CODE = { INSTALL_FAILED: 'failed' };
let test, process, source, enabled, journal, attempts;
let _paths = { service_name: path => path == _NB_OPKG_BIN ? 'netbird' : 'netbird-managed' };
let uci = { cursor: () => ({ get: () => test.connected ? '1' : '0' }) };
let binary_fs = { rename: () => true };
function _uci_binary(key) { return key == 'binary_source' ? source : null; }
function _binary_autostart(path) { return enabled[path]; }
function _trusted_binary(path) { return true; }
function _resume_on_boot() { return true; }
function _legacy_provider() { return false; }
function _local_daemon() { return process; }
function _same_inode(a,b) { return a == b; }
function _management(path) { return test.connected; }
function _file_version(path) { return '0.82.0'; }
function _save_source(next) { source = next; return true; }
function _service(verb, path) {
    if (verb == 'stop') {
        if (path != process) die('Stopped the wrong service');
        process = null;
    } else {
        enabled[path] = verb == 'enable';
    }
    return true;
}
function _binary_stopped() { return process == null; }
function _binary_started(path, version, management, disconnect) {
    if (process || !journal || management !== test.connected || disconnect === test.connected)
        die('Unexpected provider start');
    attempts++;
    process = path;
    return !test.fail || path == _NB_OPKG_BIN;
}
function access() { return false; }
function _popen_simple() { return { code: 0 }; }
function shell_quote(s) { return s; }
function system() { return 0; }
function _write_private() { journal = true; return true; }
function unlink() { journal = false; return true; }
function ok() { return true; }
function err() { return false; }
` + transaction + `
for (let scenario in [
    { connected: true, fail: true },
    { connected: false, fail: true },
    { connected: true, fail: false },
    { connected: false, fail: false },
    { connected: false, fail: false, stopped: true }
]) {
    test = scenario;
    journal = false;
    attempts = 0;
    source = 'opkg';
    enabled = {};
    enabled[_NB_OPKG_BIN] = true;
    enabled[_NB_REL_BIN] = false;
    process = test.stopped ? null : _NB_OPKG_BIN;
    let result = _switch_provider({ target: _NB_OPKG_BIN, process }, _NB_REL_BIN, 'release', '', '0.86.0');
    let expected = test.fail ? _NB_OPKG_BIN : _NB_REL_BIN;
    if (result === test.fail || journal || process != (test.stopped ? null : expected) ||
        source != (test.fail ? 'opkg' : 'release') || enabled[_NB_OPKG_BIN] !== test.fail ||
        enabled[_NB_REL_BIN] === test.fail || attempts != (test.stopped ? 0 : test.fail ? 2 : 1))
        die(sprintf('%J', { test, process, source, enabled, attempts }));
}
print('Provider rollback, exclusive starts and connection intent passed.\\n');
`;
process.stdout.write(execFileSync('ucode', ['-e', providers], { encoding: 'utf8' }));
