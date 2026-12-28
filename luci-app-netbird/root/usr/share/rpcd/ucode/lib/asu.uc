// SPDX-License-Identifier: Apache-2.0
// Never return filenames, profile contents or builder input to the browser.
import * as fs from 'fs';
import * as uci from 'uci';

const root = '/root/.config/netbird/';
const legacy = '/etc/netbird/config.json';
const runtime = '/var/run/netbird-asu';

function compatible(candidate, previous) {
    if (!match(candidate || '', /^[0-9]+\.[0-9]+\.[0-9]+$/) ||
        !match(previous || '', /^[0-9]+\.[0-9]+\.[0-9]+$/))
        return false;
    let a = split(candidate, '.'), b = split(previous, '.');
    for (let i = 0; i < 3; i++)
        if (int(a[i]) != int(b[i]))
            return int(a[i]) > int(b[i]);
    return true;
}

function read_object(path) {
    try {
        let f = fs.lstat(path);
        if (f?.type == 'file' && f.size < 524288)
            return json(fs.readfile(path));
    } catch (e) {}
    return null;
}

function validate(path, metadata) {
    let f = fs.lstat(path);
    if (f?.type != 'file' || f.uid != 0 || f.perm.group_write || f.perm.other_write)
        return 'permissions';
    if (metadata)
        return null;
    if (f.perm.group_read || f.perm.other_read) return 'permissions';
    let obj = read_object(path);
    if (type(obj?.PrivateKey) != 'string' || !match(obj.PrivateKey, /^[A-Za-z0-9+\/]{43}=$/) ||
        !obj.SSHKey || obj.CertStoreDir || obj.CertPKCS11URI)
        return 'profile';
    return null;
}

function inventory() {
    for (let dir in ['/etc/netbird', '/root/.config', '/root/.config/netbird'])
        if (fs.lstat(dir)?.type == 'link') return { reason: 'layout' };
    let old = !!fs.lstat(legacy);
    let base = fs.lstat(root + 'default.json') ? 'default.json' : 'config.json';
    let selector = root + 'active_profile.json';
    let files = [];
    if (old) push(files, legacy);
    for (let name in ['config.json', 'default.json', 'active_profile.json', 'active_profile.txt'])
        if (fs.lstat(root + name)) push(files, root + name);
    for (let dir in ['profiles.v1', 'root']) {
        let path = root + dir;
        if (!fs.lstat(path)) continue;
        if (fs.lstat(path).type != 'directory') return { reason: 'layout' };
        for (let name in (fs.lsdir(path) || []))
            if (match(name, /\.json$/)) push(files, path + '/' + name);
    }
    if (!length(files)) return { reason: 'missing' };
    if ((old && length(files) > (fs.lstat(root + 'active_profile.txt') ? 2 : 1)) || (base == 'default.json' && fs.lstat(root + 'config.json')) ||
        (fs.lstat('/var/lib/netbird/active_profile.json') &&
         read_object('/var/lib/netbird/active_profile.json')?.name != 'default') || fs.lstat('/var/lib/netbird/default.json'))
        return { reason: 'layout' };
    let active = old ? legacy : root + base;
    if (fs.lstat(selector)) {
        let sel = read_object(selector);
        if (type(sel?.name) != 'string' || !match(sel.name, /^[a-zA-Z0-9_-]+$/))
            return { reason: 'layout' };
        if (sel.name != 'default') {
            active = root + 'profiles.v1/' + sel.name + '.json';
            if (!fs.lstat(active) && sel.username == 'root')
                active = root + 'root/' + sel.name + '.json';
        }
    }
    if (index(files, active) < 0) return { reason: 'missing' };
    let required = [active];
    if (fs.lstat(selector)) push(required, selector);
    for (let path in required) {
        let reason = validate(path, path == selector);
        if (reason) return { reason };
    }
    return { files, required, layout: old ? 'config' : 'state' };
}

// Service definitions can differ from the package defaults. Inspect only the
// two path variables of a process whose executable has already been matched.
function service_paths(probe, path, defaults) {
    if (probe.error || probe.conflict) return {};
    if (!probe.running) return defaults;
    for (let inst in probe.instances) {
        if (!inst?.running || !(int(inst.pid) > 0)) continue;
        let proc = '/proc/' + int(inst.pid);
        let exe = fs.stat(proc + '/exe'), bin = path && fs.stat(path);
        if (!bin || !exe || exe.inode != bin.inode || exe.dev.major != bin.dev.major ||
            exe.dev.minor != bin.dev.minor) return {};
        let vars = split(fs.readfile(proc + '/environ', 65536) || '', '\x00');
        let paths = {};
        for (let v in vars) {
            if (index(v, 'NB_CONFIG=') == 0) paths.config = substr(v, 10);
            if (index(v, 'NB_STATE_DIR=') == 0) paths.state_dir = substr(v, 13);
        }
        return paths;
    }
    return {};
}

function matches(info, paths) {
    if (paths.config && paths.config != legacy) return false;
    if (paths.state_dir && paths.state_dir != '/root/.config/netbird') return false;
    return info.layout == 'config' ? paths.config == legacy && !paths.state_dir :
        info.layout == 'state' && !paths.config && paths.state_dir == '/root/.config/netbird';
}

function check(paths, listing, manifest) {
    let c = uci.cursor(), info = inventory();
    let previous = c.get('netbird_bin', 'binary', 'profile_version');
    let mark = c.get('netbird', 'settings', 'fwmark_base');
    let reason = info.reason;
    if (!reason && !matches(info, paths))
        reason = 'layout';
    if (!reason && listing == null) reason = 'unknown';
    let incomplete = false;
    if (!reason) {
        let lines = split(listing, '\n');
        for (let path in [...info.required, '/etc/config/netbird', '/etc/config/netbird_bin'])
            if (index(lines, path) < 0) reason = 'missing';
        for (let path in info.files) {
            if (index(info.required, path) >= 0) continue;
            let metadata = path == root + 'active_profile.txt' || match(path, /\.state\.json$/);
            if (index(lines, path) < 0 || validate(path, metadata)) {
                incomplete = true;
                break;
            }
        }
    }
    let conf = fs.readfile('/etc/sysupgrade.conf') || '';
    let status = trim(fs.readfile(runtime, 64) || '');
    let result = {
        identity: reason || 'confirmed', incomplete, image: 'unknown', source: 'unknown',
        legacy: !!match(conf, /(^|\n)\s*\/(usr\/share\/netbird|var\/lib\/netbird|etc\/netbird|usr\/bin\/netbird)(\/|\s|$)/),
        recovery: match(status, /^(waiting|download|service|ready|fallback|disabled|unavailable|space|profile)$/) ? status : '',
        marked: !!mark, version_known: !!previous
    };
    if (type(manifest) != 'string' || !manifest || length(manifest) > 32768) return result;
    // A package list alone cannot attest to the launcher, feed or target ABI.
    let package_version = match(manifest, /(^|\n)netbird[ \t]+(-[ \t]+)?([0-9]+\.[0-9]+\.[0-9]+)(-r?[0-9]+)?[ \t]*(\n|$)/);
    if (match(manifest, /(^|\n)base-files[ \t]/) &&
        (!match(manifest, /(^|\n)luci-app-netbird[ \t]/) || !package_version))
        result.image = 'missing';
    if (match(manifest, /(^|\n)netbird-release-init\s/) && !package_version)
        result.image = 'missing';
    if (package_version && previous && !compatible(package_version[3], previous))
        result.image = 'older';
    if (package_version && mark && !compatible(package_version[3], '0.78.0'))
        result.image = 'mark';
    return result;
}

return { inventory, compatible, check, matches, service_paths };
