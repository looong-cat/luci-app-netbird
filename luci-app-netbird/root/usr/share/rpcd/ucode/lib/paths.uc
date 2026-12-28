// SPDX-License-Identifier: Apache-2.0
import { access, lstat, readfile, popen, stat } from 'fs';
import * as uci from 'uci';

function safe_stock() {
    return lstat('/usr/bin/netbird')?.type == 'file' && access('/usr/bin/netbird', 'x');
}

function selected_path(configured) {
    let c = uci.cursor();
    let source = c.get('netbird_bin', 'binary', 'binary_source');
    let version = c.get('netbird_bin', 'binary', 'custom_version');
    if (!configured && (source == 'release' || source == 'custom') &&
        readfile('/var/run/netbird-asu-stock', 16) == source && safe_stock())
        return '/usr/bin/netbird';
    if (source == 'release')
        return '/usr/share/netbird/bin/netbird-release';
    if (source == 'custom' && match(version || '', /^[0-9]+(\.[0-9]+)+$/))
        return '/usr/share/netbird/bin/netbird-v' + version;
    if (source && source != 'opkg')
        return null;
    for (let path in ['/usr/bin/netbird', '/usr/sbin/netbird'])
        if (lstat(path)?.type == 'file' && access(path, 'x'))
            return path;
    return null;
}

function safe_file(path) {
    let node = lstat(path);
    return node?.type == 'file' && node.uid == 0 && !node.perm.group_write && !node.perm.other_write;
}

function file_identity(node) {
    return [node.dev.major, node.dev.minor, node.inode, node.size, node.mtime, node.ctime];
}

function verify_binary(path) {
    if (!path || !safe_file(path) || !access(path, 'x'))
        return null;
    if (index(path, '/usr/share/netbird/bin/') == 0) {
        let proof = path + '.sha256';
        let expected = safe_file(proof) ? trim(readfile(proof, 128) || '') : '';
        if (!match(expected, /^[0-9a-f]{64}$/))
            return null;
        // selected_path only returns literals or a validated numeric version.
        let fd = popen('sha256sum ' + path + ' 2>/dev/null', 'r');
        if (!fd)
            return null;
        let actual = substr(fd.read('all') || '', 0, 64);
        if (fd.close() != 0 || actual != expected)
            return null;
    }
    return path;
}

// The watchdog keeps this key in its own shell. A missing process, changed
// executable or changed receipt cannot reuse the previous verification.
function running_binary(pid, previous) {
    let path = selected_path();
    if (!path || !safe_file(path) || !access(path, 'x'))
        return null;
    if (pid && !match(pid, /^[1-9][0-9]*$/))
        return null;
    let node = lstat(path);
    if (pid) {
        let exe = stat('/proc/' + pid + '/exe');
        if (!exe || exe.inode != node.inode || exe.dev.major != node.dev.major || exe.dev.minor != node.dev.minor)
            return null;
    }
    if (index(path, '/usr/share/netbird/bin/') != 0)
        return path + ':';
    let proof = path + '.sha256';
    if (!safe_file(proof))
        return null;
    let key = pid ? sprintf('%J', [pid, file_identity(node), file_identity(lstat(proof)), trim(readfile(proof, 128) || '')]) : '';
    if ((!key || key != previous) && !verify_binary(path))
        return null;
    return path + ':' + key;
}

function resolve_netbird_bin(candidate) {
    if (candidate && !match(candidate, /^\/usr\/share\/netbird\/bin\/netbird-(release|v[0-9]+(\.[0-9]+)+)$/))
        return null;
    let path = candidate || selected_path();
    return verify_binary(path);
}

function service_name(path) {
    return path && index(path, '/usr/share/netbird/bin/') == 0 ? 'netbird-managed' : 'netbird';
}

return { running_binary, resolve_netbird_bin, selected_path, service_name };
