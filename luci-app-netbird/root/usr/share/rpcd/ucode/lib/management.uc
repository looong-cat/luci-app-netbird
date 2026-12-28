// SPDX-License-Identifier: Apache-2.0
// UCI is authoritative. Reconstruct the entire owned subset before changing it.
import * as fs from 'fs';
import * as uci from 'uci';

const dir = '/etc/netbird-fw/';
const zone = 'nb_local';

function check(value) {
    if (!value) die('invalid');
    return value;
}

function normalize(device, args) {
    check(match(device, /^[a-zA-Z][a-zA-Z0-9_-]{0,14}$/));
    let p = { device, local: [], tcp: [], echo: [], ports: [] };
    for (let k in ['local', 'tcp', 'echo', 'ports']) {
        let s = args[k] ?? '';
        check(type(s) == 'string' && length(s) <= 2048);
        for (let token in split(trim(s), /[,[:space:]]+/)) {
            if (!token) continue;
            if (k == 'ports') {
                check(match(token, /^[0-9]{1,5}$/) && int(token, 10) > 0 && int(token, 10) <= 65535);
                push(p[k], '' + int(token, 10));
                continue;
            }
            let parts = split(token, '/'), bytes = check(iptoarr(parts[0]));
            let bits = length(bytes) * 8, mask = bits;
            if (length(parts) != 1) {
                check(k != 'local' && length(parts) == 2 && match(parts[1], /^[0-9]{1,3}$/));
                mask = int(parts[1], 10);
                check(mask > 0 && mask <= bits);
                for (let i = mask; i < bits; i++)
                    bytes[i >> 3] &= ~(128 >> (i % 8));
            }
            let ip = arrtoip(bytes);
            if (k == 'local')
                check(ip != '::' && ip != '0.0.0.0' && !match(ip, /^(fe[89ab]|ff[0-9a-f]{2}:|127\.|::1$|::ffff:)/));
            push(p[k], ip + (mask == bits ? '' : '/' + mask));
        }
        p[k] = sort(uniq(p[k]));
        check(length(p[k]) <= (k == 'local' ? 4 : k == 'ports' ? 16 : 32));
    }
    return p;
}

function render(p, path) {
    let dev = '"' + p.device + '"';
    let rules = [
        '# luci-netbird-v1 ' + sprintf('%J', p),
        'chain nb_ingress {',
        'type filter hook prerouting priority dstnat + 1; policy accept;',
        'iifname != ' + dev + ' return',
        'fib daddr type != local drop',
        'ct direction reply ct state established return',
        'ct state related return',
        'ct state invalid,untracked drop'
    ];
    let sections = {
        nb_policy: { type: 'nb_policy', owner: 'luci_netbird_v1', device: p.device },
        nb_local: { type: 'zone', name: zone, device: [p.device], input: 'DROP', forward: 'DROP', output: 'ACCEPT' },
        nb_guard: { type: 'include', kind: 'nftables', path, position: 'table-prepend', enabled: '1' }
    };
    // Section type and option "type" are distinct in UCI.
    for (let k in ['local', 'tcp', 'echo', 'ports'])
        if (length(p[k])) sections.nb_policy[k] = join(' ', p[k]);
    let n = 0;
    for (let addr in p.local) {
        let v6 = index(addr, ':') >= 0, ip = v6 ? 'ip6' : 'ip';
        let family = v6 ? 'ipv6' : 'ipv4';
        for (let key in ['tcp', 'echo']) {
            let sources = filter(p[key], x => (index(x, ':') >= 0) == v6);
            let tcp = key == 'tcp';
            if (!length(sources) || (tcp && !length(p.ports))) continue;
            let name = 'nb_allow_' + n++;
            let r = sections[name] = { type: 'rule', name, src: zone, family,
                src_ip: sources, proto: tcp ? 'tcp' : v6 ? 'icmpv6' : 'icmp', target: 'ACCEPT' };
            let prefix = ip + ' saddr { ' + join(', ', sources) + ' } ct original ' + ip + ' daddr ' + addr + ' ';
            // No dest_ip on the fw4 input rule: local SSH DNAT changes it.
            // Match both ports in the same expression, even for two allowed ports.
            if (tcp) {
                r.dest_port = p.ports;
                for (let port in p.ports)
                    push(rules, prefix + 'tcp dport ' + port + ' ct original proto-dst ' + port + ' return');
            } else {
                r.icmp_type = 'echo-request';
                push(rules, prefix + (v6 ? 'icmpv6' : 'icmp') + ' type echo-request return');
            }
        }
    }
    // Related ICMP errors (including IPv6 packet-too-big) returned above.
    push(rules, 'drop comment "nb-policy-' + fs.basename(path) + '"', '}', 'chain nb_transit {',
         'type filter hook forward priority filter - 1; policy accept;',
         'iifname ' + dev + ' drop', 'oifname ' + dev + ' drop', '}',
         // The daemon can prepend ACCEPT to external forward hooks. Check
         // outbound transit again before SNAT, outside its hook selection.
         'chain nb_egress {', 'type filter hook postrouting priority srcnat - 1; policy accept;',
         'oifname ' + dev + ' fib saddr type != local drop', '}');
    for (let name, r in sections) {
        let t = r.type;
        delete r.type;
        if (r.kind) { r.type = r.kind; delete r.kind; }
        sections[name] = { type: t, values: r };
    }
    return { sections, fragment: join('\n', rules) + '\n' };
}

function matches(c, name, section) {
    let s = c.get_all('firewall', name);
    if (!s || s['.type'] != section.type) return false;
    for (let k, v in s)
        if (substr(k, 0, 1) != '.' && !(k in section.values)) return false;
    for (let k, v in section.values)
        if (sprintf('%J', s[k]) != sprintf('%J', v)) return false;
    return true;
}

function owned(c) {
    if (!c.get('firewall', 'nb_policy')) return null;
    let s = c.get_all('firewall', 'nb_policy');
    let p = normalize(s.device, s);
    let path = c.get('firewall', 'nb_guard', 'path');
    check(match(path || '', /^\/etc\/netbird-fw\/[a-f0-9-]{36}\.nft$/));
    let spec = render(p, path), st = fs.lstat(path);
    check(st?.type == 'file' && !st.uid && !(st.mode & 18) && fs.realpath(path) == path &&
          fs.readfile(path) == spec.fragment);
    for (let name, section in spec.sections) check(matches(c, name, section));
    return { p, path, spec };
}

function readcmd(cmd) {
    let f = fs.popen(cmd + ' 2>/dev/null');
    if (!f) return null;
    let out = f.read('all');
    return f.close() == 0 ? out : null;
}

function edit(c, remove, sections) {
    for (let name in remove) check(c.delete('firewall', name));
    for (let name, section in sections) {
        check(c.set('firewall', name, section.type));
        for (let k, v in section.values) check(c.set('firewall', name, k, v));
    }
}

// fw4 has no --confdir. Run its installed print template against a private
// cursor. Never invoke "start" or update the live fw4 state file here.
function candidate(remove, sections, diagnostic) {
    let tmp = '/tmp/nb-fw.' + trim(fs.readfile('/proc/sys/kernel/random/uuid'));
    check(fs.mkdir(tmp, 0700));
    let valid = false, failure = 'candidate';
    try {
        check(fs.writefile(tmp + '/firewall', fs.readfile('/etc/config/firewall')));
        let c = uci.cursor(tmp, tmp + '/delta');
        check(fs.mkdir(tmp + '/delta', 0700));
        check(c.load('firewall'));
        edit(c, remove, sections);
        check(c.commit('firewall'));
        for (let name, s in sections) check(matches(c, name, s));
        let adapter = (getenv('NBLIB') || '/usr/share/rpcd/ucode/lib') + '/fw4-candidate.ut';
        check(fs.symlink(adapter, tmp + '/print.ut'));
        failure = 'fw4_adapter';
        let out = check(readcmd('NB_FW_DIR=' + tmp + ' ACTION=print utpl -S ' + tmp + '/print.ut'));
        check(index(out, 'table inet fw4') >= 0 && index(out, '# nb-private-cursor') >= 0);
        failure = 'candidate';
        if (sections.nb_guard) {
            check(length(split(out, sections.nb_guard.values.path)) == 2 && index(out, 'chain input_nb_local') >= 0);
            for (let name, s in sections)
                if (s.type == 'rule') check(index(out, '!fw4: ' + name + '"') >= 0);
        } else check(index(out, dir) < 0);
        check(fs.writefile(tmp + '/rules', out));
        valid = system('nft -c -f ' + tmp + '/rules >/dev/null 2>&1') == 0;
    } catch (e) { valid = false; }
    if (!valid && diagnostic) {
        diagnostic.blocked = failure;
        if (sections.nb_guard && failure == 'candidate') {
            // Distinguish an unavailable fib expression from general nft failure.
            let probe = 'add table inet nb_probe; add chain inet nb_probe check; add rule inet nb_probe check ';
            if (system("nft -c '" + probe + "drop' >/dev/null 2>&1") == 0 &&
                system("nft -c '" + probe + "fib daddr type != local drop' >/dev/null 2>&1") != 0)
                diagnostic.blocked = 'fib';
        }
    }
    for (let file in ['delta/firewall', 'firewall', 'print.ut', 'rules'])
        fs.unlink(tmp + '/' + file);
    fs.rmdir(tmp + '/delta');
    fs.rmdir(tmp);
    return valid;
}

function dirty() {
    for (let pattern in ['/tmp/.uci/firewall', '/var/run/rpcd/uci-*/firewall',
                          '/var/run/rpcd/snapshot-files/*', '/var/run/rpcd/snapshot-delta/*'])
        for (let path in fs.glob(pattern))
            if (fs.stat(path)?.size) return true;
    return false;
}

function conflicts(c, dev, old) {
    let bad = null, dnat = false, includes = 0, routing = false;
    c.foreach('firewall', null, function(s) {
        let n = s['.name'], t = s['.type'];
        if (old && old.spec.sections[n]) return;
        if (match(n, /^(nb_allow_|nb_guard$|nb_policy$|nb_local$)/) || s.name == zone ||
            s.src == zone || s.dest == zone) bad = 'ownership';
        if (t == 'defaults')
            for (let flag in [s.flow_offloading, s.flow_offloading_hw])
                if (match(flag || '', /^(1|true|yes|on)$/i)) bad ||= 'offload';
        if (t == 'redirect') dnat = true;
        if (t == 'zone') {
            if (s.name == 'netbird' || n == 'netbird') routing = true;
            for (let net in (type(s.network) == 'array' ? s.network : [s.network || '']))
                if (net && (net == dev || c.get('network', net, 'device') == dev ||
                            c.get('network', net, 'ifname') == dev)) bad = 'zone';
            for (let d in (type(s.device) == 'array' ? s.device : [s.device || '']))
                if (d == dev || (substr(d, -1) == '+' && index(dev, substr(d, 0, -1)) == 0))
                    bad = 'zone';
        }
        if (t == 'include') {
            includes++;
            if (index(s.path || '', dir) == 0 || match(s.path || '', /netbird|nb_mgmt/i)) bad = 'manual';
        }
        if (s.src == 'netbird' || s.dest == 'netbird' || n == 'nb_route') routing = true;
        if (s.name == 'nb_mgmt' || n == 'nb_mgmt') bad = 'manual';
    });
    for (let f in fs.glob('/etc/nftables.d/*.nft')) {
        includes++;
        let text = fs.readfile(f);
        if (text == null || match(f, /netbird/i) || index(text, dev) >= 0 || index(text, 'nb_mgmt') >= 0)
            bad = 'manual';
    }
    return { conflict: bad, dnat, includes, routing };
}

function inputACL(items, dev, family) {
    let name = 'netbird-acl-input-filter', chain = false, jumped = false;
    for (let item in items) {
        let c = item.chain, r = item.rule;
        if (c) {
            if (chain || c.family != family || c.table != 'netbird' || c.name != name ||
                c.type != 'filter' || c.hook != 'input') return false;
            chain = true;
        } else if (r) {
            if (!chain || r.family != family || r.table != 'netbird' || r.chain != name ||
                type(r.expr) != 'array') return false;
            let expr = filter(r.expr, x => !('counter' in x));
            let m = expr[0]?.match;
            if (length(expr) != 2 || m?.op != '==' || m.left?.meta?.key != 'iifname' ||
                type(m.right) != 'string' || index(m.right, '*') >= 0) return false;
            if (m.right != dev) continue;
            if (jumped) return 'drop' in expr[1];
            if (expr[1]?.jump?.target != 'netbird-acl-input-rules') return false;
            jumped = true;
        } else if (!item.metainfo) return false;
    }
    return false;
}

function acl(dev, family) {
    try {
        let out = readcmd('nft -j list chain ' + family + ' netbird netbird-acl-input-filter');
        return !!out && inputACL(json(out).nftables, dev, family);
    } catch (e) { return false; }
}

function status(c, dev) {
    let old, broken = false;
    try { old = owned(c); } catch (e) { broken = true; }
    let s = conflicts(c, dev, old);
    let managed = old || broken || c.get('firewall', 'nb_guard') || c.get('firewall', zone);
    s.mode = managed ? 'management_only' : c.get('firewall', 'nb_route', 'owner') == 'luci_netbird_v1'
        ? 'routing' : 'unmanaged';
    s.device = fs.stat('/sys/class/net/' + dev) ? dev : null;
    s.configured_device = dev;
    s.policy = old?.p;
    s.fragment = old?.path;
    s.acl_verified = !!old;
    for (let addr in old?.p.local || [])
        if (!acl(dev, index(addr, ':') >= 0 ? 'ip6' : 'ip')) s.acl_verified = false;
    s.fw4 = fs.access('/sbin/fw4', 'x');
    s.rules_active = null;
    if (broken || (managed && !old)) s.conflict = 'ownership';
    if (old && old.p.device != dev) s.conflict = 'rename';
    let table = s.fw4 ? readcmd('nft list table inet fw4') : null;
    if (table == null) s.unknown = 'fw4';
    else {
        if (index(table, 'nb_mgmt') >= 0 || index(readcmd('nft list tables') || '', ' nb_mgmt') >= 0) s.conflict = 'manual';
        if (index(table, 'flowtable ') >= 0) s.conflict ||= 'offload';
        if (index(table, 'dnat ') >= 0) s.dnat = true;
        let present = index(table, 'chain nb_ingress {') >= 0;
        // fw4 flushes its table on reload, leaving empty chain shells.
        if (!managed && index(table, 'nb-policy-') >= 0) s.conflict = 'ownership';
        s.rules_active = !!old && present &&
            index(table, 'nb-policy-' + fs.basename(old.path)) >= 0 && index(table, 'chain nb_egress {') >= 0 &&
            index(table, 'chain nb_transit {') >= 0 && index(table, 'chain input_nb_local {') >= 0 &&
            index(table, 'oifname "' + dev + '" drop') >= 0 && index(table, 'iifname "' + dev + '" drop') >= 0 &&
            index(table, 'fib daddr type != local drop') >= 0 &&
            index(table, 'oifname "' + dev + '" fib saddr type != local drop') >= 0;
        if (s.rules_active)
            for (let name, rule in old.spec.sections)
                if (rule.type == 'rule' && index(table, '!fw4: ' + name + '"') < 0) s.rules_active = false;
    }
    if (s.rules_active && system('fw4 check >/dev/null 2>&1') != 0) s.rules_active = false;
    if (!s.device) s.unknown ||= 'device';
    return s;
}

function guard(c, dev) {
    if (dirty() || c.get('firewall', 'nb_policy') || c.get('firewall', 'nb_guard') ||
        c.get('firewall', zone)) return false;
    let marker = { type: 'nb_route', values: { owner: 'luci_netbird_v1', device: dev } };
    let expected = {
        netbird: { type:'zone', values:{ name:'netbird', input:'ACCEPT', output:'ACCEPT',
            forward:'ACCEPT', masq:'1', mtu_fix:'1', device:[dev] } },
        lan_to_netbird: { type:'forwarding', values:{src:'lan', dest:'netbird'} },
        netbird_to_lan: { type:'forwarding', values:{src:'netbird', dest:'lan'} }
    };
    for (let name in ['lan_to_netbird', 'netbird_to_lan'])
        if (c.get('firewall', name)) marker.values[name] = '1';
    let tagged = matches(c, 'nb_route', marker);
    if (c.get('firewall', 'nb_route') && !tagged) return false;
    for (let n, section in expected)
        if (c.get('firewall', n) && (!tagged || !matches(c, n, section))) return false;
    if (tagged) expected.nb_route = marker;
    let info = conflicts(c, dev, {spec:{sections: tagged ? expected : {}}});
    return !info.routing && (!info.conflict || info.conflict == 'offload');
}

function ready(c, s, p) {
    if (dirty()) return 'pending';
    if (!p) {
        // Removing a verified policy cannot admit new offloaded flows into it.
        if (s.conflict && s.conflict != 'offload') return s.conflict;
        if (!s.policy) return 'ownership';
        return s.fw4 ? null : 'fw4';
    }
    if (s.conflict || s.routing) return s.conflict || 'routing';
    if (s.unknown) return s.unknown;
    if (index(['1', null], c.get('netbird', 'settings', 'enable_firewall')) < 0 ||
        (!length(p.local) && !acl(p.device, 'ip') && !acl(p.device, 'ip6'))) return 'acl';
    let addrs = readcmd('ip -o addr show dev ' + p.device);
    let local = [];
    for (let line in split(addrs || '', '\n')) {
        let m = match(line, / inet6? ([0-9a-fA-F.:]+)\//);
        if (m && !match(line, / tentative| dadfailed/)) push(local, arrtoip(iptoarr(m[1])));
    }
    for (let addr in p.local) {
        if (index(local, addr) < 0) return 'address';
        if (!acl(p.device, index(addr, ':') >= 0 ? 'ip6' : 'ip')) return 'acl';
    }
    return null;
}

function plan(c, dev, a, prepare, provider) {
    let s = status(c, dev), p;
    if (a.mode == 'management_only') p = normalize(dev, a);
    else check(a.mode == 'unmanaged' && s.mode == 'management_only');
    let reason = ready(c, s, p) || provider;
    if (reason) return { blocked: reason, status: s };
    let old = owned(c);
    let same = old && sprintf('%J', old.p) == sprintf('%J', p);
    if (same) return s.rules_active ? { unchanged: true } : { blocked:'runtime' };
    let path = dir + trim(fs.readfile('/proc/sys/kernel/random/uuid')) + '.nft';
    let next = p ? render(p, path) : {sections:{}};
    let remove = keys(old?.spec.sections || {});
    let result = { remove, sections: next.sections, previous: old?.path, policy:p,
        includes: s.includes, dnat: s.dnat, device: s.device };
    if (!prepare) return result;
    if (p) {
        if (!fs.lstat(dir)) check(fs.mkdir(dir, 0700));
        check(fs.realpath(dir) == '/etc/netbird-fw' && fs.stat(dir).uid == 0 && !(fs.stat(dir).mode & 18));
        let f = check(fs.open(path, 'wx', 0600));
        let n = f.write(next.fragment);
        f.close();
        if (n != length(next.fragment)) { fs.unlink(path); die('write'); }
    }
    let diagnostic = { blocked:'pending' };
    if (!candidate(remove, next.sections, diagnostic) || dirty()) {
        if (p) fs.unlink(path);
        return diagnostic;
    }
    return result;
}

// Called only after rpcd confirm/rollback. Refuse to collect an edited
// fragment, a referenced version or a version still covered by rollback.
function release(path) {
    if (!match(path || '', /^\/etc\/netbird-fw\/[a-f0-9-]{36}\.nft$/) ||
        dirty() || fs.realpath(path) != path || fs.lstat(path)?.type != 'file' ||
        fs.lstat(path).uid || fs.lstat(path).size > 262144) return false;
    let text = fs.readfile(path), config = fs.readfile('/etc/config/firewall');
    let header = match(split(text || '', '\n')[0], /^# luci-netbird-v1 (.+)$/);
    if (!config || index(config, path) >= 0 || !header) return false;
    let p = json(header[1]), raw = {};
    for (let k in ['local', 'tcp', 'ports', 'echo']) raw[k] = join(' ', p[k]);
    if (render(normalize(p.device, raw), path).fragment != text) return false;
    return fs.unlink(path);
}

return { normalize, render, inputACL, candidate, owned, edit, status, guard, plan, release };
