// Disposable OpenWrt VM only, after test-management.uc and procd startup.
import * as fs from 'fs';
import * as uci from 'uci';
import * as ubus from 'ubus';

assert(fs.stat('/tmp/isolated-fw4-test'));
let m = loadfile('/usr/share/rpcd/ucode/lib/management.uc')();
let bus = ubus.connect();
let sid = bus.call('session', 'create', {})?.ubus_rpc_session;
assert(sid);
function request(obj, method, data) {
    let reply = bus.call(obj, method, { ...data, ubus_rpc_session: sid });
    assert(!ubus.error(), method);
    return reply;
}
request('session', 'grant', {scope:'uci', objects:[['firewall','write'], ['firewall','read']]});
function current() {
    let state = request('luci.netbird', 'get_automation_status', {}).data;
    assert(state.mode == 'management_only' && state.acl_verified && state.rules_active, 'runtime');
    return state.fragment;
}
let before = current();
for (let method in ['setup_forwarding', 'setup_firewall_zone', 'teardown_automation'])
    assert(!request('luci.netbird', method, {}).ok, method);
assert(system('chmod +x /etc/init.d/netbird-settings && /etc/init.d/netbird-settings start') == 0);
let original = fs.readfile('/etc/config/firewall'), path;
for (let action in ['rollback', 'timeout', 'confirm']) {
    let next = m.plan(uci.cursor(), 'mesh0', {
        mode:'management_only', local:'192.0.2.1', ports:'22', tcp:'192.0.2.2'
    }, true, null);
    assert(next.sections, next.blocked || 'prepare');
    for (let section in next.remove)
        request('uci', 'delete', {config:'firewall', section});
    for (let name, s in next.sections)
        request('uci', 'add', {config:'firewall', name, type:s.type, values:s.values});
    path = next.sections.nb_guard.values.path;
    assert(request('luci.netbird','arm_management',{path}).data.armed, 'arm');
    assert(length(request('uci','changes',{}).changes.firewall));
    request('uci','apply',{rollback:true, timeout: action == 'timeout' ? 12 : 45});
    sleep(5000);
    assert(current() == path, 'new rules');
    assert(!m.release(before), 'snapshot protected');
    if (action != 'timeout') request('uci',action,{});
    sleep(action == 'timeout' ? 12000 : 5000);
    assert(current() == (action == 'confirm' ? path : before), action);
    if (action != 'confirm') {
        assert(fs.readfile('/etc/config/firewall') == original);
        assert(!length(request('uci','changes',{}).changes.firewall), 'restored delta');
        assert(!fs.stat(path), 'unused fragment');
        assert(!fs.stat('/var/run/netbird-firewall-rollback'));
    }
    print(action, ' OK\n');
}
assert(request('luci.netbird','release_management',{path:before}).data.removed);
assert(!fs.stat('/var/run/netbird-firewall-rollback'));
assert(system('uci set firewall.@defaults[0].flow_offloading=1 && uci commit firewall') == 0);
assert(m.plan(uci.cursor(), 'mesh0', {mode:'management_only'}, false, null).blocked == 'offload');
let exitPlan = request('luci.netbird', 'prepare_management', { mode:'unmanaged' }).data;
assert(exitPlan.remove, exitPlan.blocked || 'exit');
for (let section in exitPlan.remove)
    request('uci','delete',{config:'firewall', section});
assert(request('luci.netbird','arm_management',{path:''}).data.armed, 'arm exit');
request('uci','apply',{rollback:true, timeout:45});
sleep(5000);
let cleared = request('luci.netbird', 'get_automation_status', {}).data;
assert(cleared.mode == 'unmanaged' && cleared.conflict == 'offload' && cleared.rules_active === false, 'exit runtime');
request('uci','rollback',{});
sleep(5000);
assert(current() == path, 'exit rollback');
assert(!length(request('uci','changes',{}).changes.firewall));
print('exit rollback OK\n');
