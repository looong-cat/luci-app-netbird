// SPDX-License-Identifier: Apache-2.0
// rpcd restores its saved delta as well as /etc/config/firewall on rollback.
// Bind cleanup to the originating save directory, not a stored session token.
import * as fs from 'fs';
import * as uci from 'uci';

const root = '/var/run/rpcd/';
const receipt = '/var/run/netbird-firewall-rollback';
const snapshot = root + 'snapshot-delta/firewall';
const config = '/etc/config/firewall';

function digest(file) {
    // Only fixed system paths are passed here.
    let f = fs.popen('sha256sum ' + file + ' 2>/dev/null');
    if (!f) return null;
    let sum = substr(f.read('all'), 0, 64);
    return f.close() == 0 && match(sum, /^[a-f0-9]{64}$/) ? sum : null;
}

function arm(m, sid, path) {
    if (!match(sid || '', /^[0-9a-f]{32}$/) || fs.stat(snapshot)) return false;
    let dir = root + 'uci-' + sid, st = fs.lstat(dir);
    if (st?.type != 'directory' || st.uid || fs.stat('/tmp/.uci/firewall')?.size) return false;
    let delta = fs.readfile(dir + '/firewall');
    let c = uci.cursor('/etc/config', dir);
    let old = m.owned(uci.cursor()), next = m.owned(c);
    if ((next?.path || '') != path || (!old && !next)) return false;

    // rpcd uses list-add even for the first element of a multi-value list.
    let expected = [];
    for (let name in keys(old?.spec.sections || {})) push(expected, ['remove', name]);
    for (let name, section in next?.spec.sections || {}) {
        push(expected, ['set', name, section.type]);
        for (let k, v in section.values) {
            if (type(v) == 'array') {
                for (let item in v) push(expected, ['list-add', name, k, item]);
            } else push(expected, ['set', name, k, v]);
        }
    }
    if (sprintf('%J', c.changes('firewall').firewall) != sprintf('%J', expected)) return false;
    let base = digest(config);
    if (!base || !delta || fs.readfile(dir + '/firewall') != delta || fs.stat(snapshot)) return false;
    let record = sprintf('%J', { base, delta, path, inode:st.inode, started:time() });
    let tmp = receipt + '.' + trim(fs.readfile('/proc/sys/kernel/random/uuid'));
    let f = fs.open(tmp + '.new', 'wx', 0600);
    if (!f) return false;
    let written = f.write(record);
    f.close();
    if (written == length(record) && fs.rename(tmp + '.new', receipt)) return true;
    fs.unlink(tmp + '.new');
    return false;
}

function cleanup(m) {
    let raw = fs.readfile(receipt);
    if (!raw) return;
    let r = json(raw);
    if (time() - r.started > 300) {
        fs.unlink(receipt);
        return;
    }
    // The first config.change must belong to this exact rollback snapshot.
    if (fs.stat(snapshot)) {
        if (!r.observed && fs.readfile(snapshot) == r.delta &&
            digest(root + 'snapshot-files/firewall') == r.base) {
            r.observed = true;
            fs.writefile(receipt, sprintf('%J', r));
        }
        return;
    }
    if (!r.observed || fs.stat(root + 'snapshot-files/firewall') ||
        fs.stat('/tmp/.uci/firewall')?.size || digest(config) != r.base) return;
    for (let dir in fs.glob(root + 'uci-*')) {
        let st = fs.lstat(dir);
        if (st?.type != 'directory' || st.uid || st.inode != r.inode) continue;
        let file = dir + '/firewall';
        if (!fs.stat(file)?.size) break;
        if (fs.lstat(file)?.type != 'file' || fs.readfile(file) != r.delta) return;
        let c = uci.cursor('/etc/config', dir);
        if (!c.load('firewall') || fs.readfile(file) != r.delta || !c.revert('firewall')) return;
        break;
    }
    if (r.path) m.release(r.path);
    if (fs.readfile(receipt) == raw) fs.unlink(receipt);
}

function finish(sid) {
    if (!match(sid || '', /^[0-9a-f]{32}$/) || fs.stat(snapshot)) return;
    let dir = root + 'uci-' + sid, raw = fs.readfile(receipt);
    if (raw && !fs.stat(dir + '/firewall')?.size && fs.stat(dir)?.inode == json(raw).inode)
        fs.unlink(receipt);
}

return { arm, cleanup, finish };
