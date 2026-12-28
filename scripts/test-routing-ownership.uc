// Disposable OpenWrt rootfs with an isolated network namespace.
import * as fs from 'fs';
import * as uci from 'uci';
assert(fs.stat('/.dockerenv') && !fs.stat('/etc/config/network'));
let rpc = loadfile('/usr/share/rpcd/ucode/netbird.uc')()['luci.netbird'];
function call(method, args) {
    return rpc[method].call({args:args || {}});
}
assert(call('get_automation_status').data.mode == 'unmanaged');
assert(call('setup_firewall_zone').ok);
assert(call('get_automation_status').data.mode == 'routing');
assert(call('setup_forwarding', {lan_to_netbird:true, netbird_to_lan:true}).ok);
assert(call('setup_forwarding', {lan_to_netbird:true}).ok);
assert(call('teardown_automation').ok);
let c = uci.cursor();
c.set('firewall','netbird','zone');
c.set('firewall','netbird','device',['mesh0','mesh1']);
assert(c.commit('firewall'));
let before = fs.readfile('/etc/config/firewall');
assert(!call('teardown_automation').ok);
assert(!call('setup_firewall_zone').ok);
assert(before == fs.readfile('/etc/config/firewall'));
print('Routing ownership OK\n');
