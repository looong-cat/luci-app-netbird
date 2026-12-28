// Run only inside an isolated OpenWrt test image.
import * as fs from 'fs';
import * as uci from 'uci';
assert(fs.stat("/tmp/isolated-fw4-test") && !fs.lstat("/etc/netbird-fw/00000000-0000-0000-0000-000000000001.nft"));
let m = loadfile('/usr/share/rpcd/ucode/lib/management.uc')();
let p = m.normalize('mesh0', {
    local:'192.0.2.1 2001:db8::1', ports:'22,80,443 22',
    tcp:'192.0.2.2 192.0.2.3 2001:db8::2', echo:'192.0.2.2 2001:db8::2'
});
let path = '/etc/netbird-fw/00000000-0000-0000-0000-000000000001.nft';
let spec = m.render(p, path);
assert(fs.writefile(path, 'invalid nftables input\n'));
assert(!m.candidate([], spec.sections));
assert(fs.writefile(path, spec.fragment));
assert(m.candidate([], spec.sections), 'candidate');
print('candidate OK\n');
let c = uci.cursor();
m.edit(c, [], spec.sections);
assert(c.commit('firewall'));
assert(m.owned(uci.cursor()));
assert(system('fw4 start') == 0);
assert(m.status(uci.cursor(), 'mesh0').rules_active);
assert(m.status(uci.cursor(), "mesh0").acl_verified, "ACL");
let a = {mode:"management_only", local:join(" ",p.local), ports:join(" ",p.ports), tcp:join(" ",p.tcp), echo:join(" ",p.echo)};
let noop = m.plan(uci.cursor(), "mesh0", a, false, null);
assert(noop.unchanged, noop.blocked || "no-op");
assert(!m.guard(uci.cursor(),"mesh0"));
assert(m.candidate(keys(spec.sections), {}));
print('active OK\n');
for (let val in ['22;id', '0', '-1', '65536', '1e2']) {
    let rejected = false;
    try { m.normalize('mesh0', {ports:val}); } catch (e) { rejected = true; }
    assert(rejected, 'port');
}
assert(m.normalize('mesh0', {tcp:'192.0.2.2/24'}).tcp[0] == '192.0.2.0/24');
assert(!m.release(path));
a.ports = '22';
let change = m.plan(uci.cursor(), 'mesh0', a, true, null);
assert(change.sections, change.blocked || 'prepare');
assert(m.release(change.sections.nb_guard.values.path), 'gc');
assert(fs.writefile(path, spec.fragment + '# modified\n'));
assert(m.status(uci.cursor(), 'mesh0').conflict == 'ownership');
assert(fs.writefile(path, spec.fragment));
let manual = '/etc/nftables.d/44-netbird.nft';
assert(!fs.lstat(manual));
assert(fs.writefile(manual, '# manual\n'));
assert(m.status(uci.cursor(), 'mesh0').conflict == 'manual');
fs.unlink(manual);
let pending = uci.cursor();
assert(pending.set('firewall', 'another_zone', 'zone'));
assert(pending.save('firewall'));
assert(m.plan(uci.cursor(), 'mesh0', a, false, null).blocked == 'pending');
assert(pending.revert('firewall'));
print('guards OK\n');
