// Run with the package files in an isolated OpenWrt rootfs.
let m = loadfile('/usr/share/rpcd/ucode/lib/management.uc')();
let name = 'netbird-acl-input-filter';
function rule(dev, verdict) {
    return { rule: { family:'ip', table:'netbird', chain:name, expr:[
        {match:{op:'==', left:{meta:{key:'iifname'}}, right:dev}},
        {counter:{packets:1, bytes:64}}, verdict
    ] } };
}
let header = {chain:{family:'ip', table:'netbird', name, type:'filter', hook:'input'}};
let jump = rule('mesh0', {jump:{target:'netbird-acl-input-rules'}});
let drop = rule('mesh0', {drop:null});
let allow = rule('mesh0', {accept:null});
assert(m.inputACL([header,rule('other0',{drop:null}),jump,drop], 'mesh0', 'ip'));
for (let items in [[header,jump], [header,drop,jump], [header,allow,jump,drop],
                   [header,jump,allow,drop], [header,rule('mesh*',{accept:null}),jump,drop],
                   [header,rule('mesh0',{jump:{target:'unknown'}}),drop]])
    assert(!m.inputACL(items, 'mesh0', 'ip'));
assert(!m.inputACL([header,jump,drop], 'mesh0', 'ip6'));
print('ACL JSON OK\n');
