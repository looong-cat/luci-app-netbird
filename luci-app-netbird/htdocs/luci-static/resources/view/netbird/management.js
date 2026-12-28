'use strict';
'require baseclass';
'require rpc';
'require ui';

function method(object, method, params) {
	return rpc.declare({ object: object, method: method, params: params || [], reject: true });
}

var fields = ['local', 'tcp', 'ports', 'echo'];
var preview = method('luci.netbird', 'preview_management', ['mode'].concat(fields));
var prepare = method('luci.netbird', 'prepare_management', ['mode'].concat(fields));
var arm = method('luci.netbird', 'arm_management', ['path']);
var release = method('luci.netbird', 'release_management', ['path']);
var status = method('luci.netbird', 'get_automation_status');
var changes = method('uci', 'changes');
var add = method('uci', 'add', ['config', 'type', 'name', 'values']);
var remove = method('uci', 'delete', ['config', 'section']);
var apply = method('uci', 'apply', ['rollback', 'timeout']);
var confirm = method('uci', 'confirm');
var rollback = method('uci', 'rollback');
var revert = method('uci', 'revert', ['config']);

var reasons = {
	acl: _('NetBird needs separate inbound rules for IPv4 and IPv6.'),
	address: _('Verify the local addresses on the NetBird device.'),
	provider: _('Start the selected NetBird client and check its status.'),
	device: _('NetBird device not found.'),
	fw4: _('Could not verify firewall4 rules.'),
	pending: _('Finish applying changes or wait for NetBird recovery to complete.'),
	offload: _('Flow offloading can bypass restrictions. Disable it and wait for active connections to close.'),
	fw4_adapter: _('Could not validate the configuration with this version of firewall4.'),
	fib: _('The kernel cannot check nftables fib rules. Check the nft_fib modules.'),
	candidate: _('Firewall rule validation failed.'),
	runtime: _('The loaded rules could not be verified.'),
	rename: _('NetBird device name changed.'),
	manual: _('NetBird firewall rules were configured manually.'),
	ownership: _('The existing policy or fragment was modified.'),
	zone: _('Another zone already uses this device.'),
	routing: _('Disable NetBird routing first.')
};

function read(res) {
	if (!res || !res.ok)
		throw new Error(res && res.message ? _(res.message) : reasons.runtime);
	if (res.data.blocked)
		throw new Error(reasons[res.data.blocked] || reasons.runtime);
	return res.data;
}

function notify(e) {
	ui.hideModal();
	ui.addNotification(null, E('p', {}, String(e.message || e)), 'error');
}

function button(label, fn) {
	return E('button', { 'class': 'btn cbi-button', type: 'button', click: ui.createHandlerFn(null, fn) }, label);
}

function diff(plan) {
	var lines = plan.remove.map(function(n) { return '- ' + n; });
	Object.keys(plan.sections).forEach(function(n) {
		var s = plan.sections[n];
		lines.push('+ ' + s.type + ' ' + n);
		Object.keys(s.values).forEach(function(k) {
			if (k !== 'path') lines.push('    ' + k + ' ' + [].concat(s.values[k]).join(' '));
		});
	});
	return lines.join('\n');
}

// rpcd records named sections as set, with one list-add per element.
// Keep ordering and duplicates significant, including repeated writes.
function expectedDelta(plan, preview) {
	var delta = plan.remove.map(name => ['remove', name]);
	for (var [name, section] of Object.entries(plan.sections)) {
		delta.push(['set', name, section.type]);
		for (var [key, value] of Object.entries(section.values)) {
			if (Array.isArray(value))
				value.forEach(item => delta.push(['list-add', name, key, item]));
			else {
				// The immutable filename is allocated again during preparation.
				if (preview && name === 'nb_guard' && key === 'path') value = null;
				delta.push(['set', name, key, value]);
			}
		}
	}
	return JSON.stringify(delta);
}

function sleep(ms) { return new Promise(function(resolve) { window.setTimeout(resolve, ms); }); }

async function verify(plan) {
	var s = read(await status());
	if ((s.conflict && (plan.policy || s.conflict !== 'offload')) || (plan.policy
		? !s.rules_active || !s.acl_verified || s.fragment !== plan.sections.nb_guard.values.path
		: s.mode !== 'unmanaged' || s.rules_active !== false))
		throw new Error(reasons.runtime);
}

// Only use the current LuCI session. rpcd keeps the rollback deadline even
// when the browser disappears. Never confirm based on connectivity polling.
async function install(args, shown) {
	var staged = { remove: [], sections: {} }, applied = false, plan;
	async function discard() {
		if (applied) await rollback();
		var now = (await changes()).changes || {};
		// rpcd reverts the entire package, so never discard a mixed delta.
		if (now.firewall && now.firewall.length) {
			if (JSON.stringify(now.firewall) !== expectedDelta(staged))
				throw new Error(_('Other firewall changes detected. Pending changes were left intact. Review them before applying.'));
			await revert('firewall');
		}
		await release(plan.policy ? plan.sections.nb_guard.values.path : '');
	}
	try {
		if (Object.keys((await changes()).changes || {}).length) throw new Error(reasons.pending);
		plan = read(await prepare.apply(null, args));
		if (plan.unchanged || plan.previous !== shown.previous || plan.dnat !== shown.dnat || plan.includes !== shown.includes || expectedDelta(plan, true) !== expectedDelta(shown, true))
			throw new Error(reasons.pending);
		if (Object.keys((await changes()).changes || {}).length) throw new Error(reasons.pending);
		for (var name of plan.remove) {
			await remove('firewall', name);
			staged.remove.push(name);
		}
		for (var key of Object.keys(plan.sections)) {
			var s = plan.sections[key];
			await add('firewall', s.type, key, s.values);
			staged.sections[key] = s;
		}
		if (!read(await arm(plan.policy ? plan.sections.nb_guard.values.path : '')).armed)
			throw new Error(reasons.pending);
		var pending = (await changes()).changes || {};
		if (JSON.stringify(pending.firewall) !== expectedDelta(plan) || Object.keys(pending).length !== 1)
			throw new Error(reasons.pending);
		await apply(true, 90);
		applied = true;
		for (var i = 0; i < 10; i++) {
			await sleep(1000);
			try { await verify(plan); break; }
			catch (e) { if (i === 9) throw e; }
		}
		ui.showModal(_('Verify connectivity'), [
			E('p', {}, _('Start a new SSH session or open LuCI in a new tab. Confirm here only if you still have access. Without confirmation, the previous settings will be restored 90 seconds after applying the changes.')),
			button(_('Revert changes'), async function() {
				try { await discard(); location.reload();
				} catch (e) { notify(e); }
			}), ' ',
			button(_('Confirm access'), async function() {
				try {
					await verify(plan);
					await confirm();
					await release(plan.previous || '');
					location.reload();
				} catch (e) { notify(e); }
			})
		]);
	} catch (e) {
		if (plan && !plan.unchanged) {
			try { await discard(); } catch (failure) { notify(failure); return; }
		}
		notify(e);
	}
}

return baseclass.extend({
	render: function(s, routing) {
		var labels = [_('Router addresses on NetBird'), _('Allowed TCP sources (IP or CIDR)'), _('TCP ports'), _('Allowed ping sources (IP or CIDR)')];
		var controls = {}, form = E('div');
		fields.forEach(function(k, i) {
			var value = s.policy ? s.policy[k].join(' ') : k === 'ports' ? '22 80 443' : '';
			controls[k] = E('input', { type: 'text', 'class': 'cbi-input-text', maxlength: 2048, value: value });
			form.appendChild(E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, labels[i]),
				E('div', { 'class': 'cbi-value-field' }, [controls[k]])
			]));
		});
		var active = s.mode === 'management_only';
		var select = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { value: 'unmanaged' }, _('Unmanaged')),
			E('option', { value: 'management_only', disabled: s.fw4 ? null : '' }, _('Management only')),
			E('option', { value: 'routing', disabled: active ? '' : null }, _('Routing'))
		]);
		select.value = s.mode || 'unmanaged';
		var action = button(_('Preview changes'), async function() {
			var args = [select.value].concat(fields.map(function(k) { return controls[k].value; }));
			try {
				var plan = read(await preview.apply(null, args));
				if (plan.unchanged) return ui.addNotification(null, E('p', {}, _('No changes.')), 'info');
				ui.showModal(_('Preview changes'), [
					E('p', {}, plan.policy ? _('Only listed sources can access the router over NetBird. NetBird must also allow access. Empty lists deny access. Forwarding is blocked in both directions.')
						: _('Removing the policy also removes the input and transit restrictions.')),
					E('p', {}, _('You may lose this connection. Make sure you have another way to connect.')),
					E('p', {}, [plan.device || reasons.device, _('Includes detected: %d').format(plan.includes), plan.dnat ? _('DNAT detected') : ''].join(' ')),
					E('pre', {}, diff(plan)),
					button(_('Cancel'), ui.hideModal), ' ',
					button(_('Apply firewall changes'), function() { return install(args, plan); })
				]);
			} catch (e) { notify(e); }
		});
		function update() {
			routing.hidden = select.value !== 'routing';
			form.hidden = select.value !== 'management_only';
			action.hidden = form.hidden && !(active && select.value === 'unmanaged');
		}
		select.addEventListener('change', update);
		update();
		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Firewall mode')), select,
			E('p', {}, [s.device || reasons.device, ' · ', s.rules_active ? _('Filter active') : _('Filter not verified'),
				' · ', _('Includes detected: %d').format(s.includes || 0), s.dnat ? ' · ' + _('DNAT detected') : '',
				s.routing ? ' · ' + _('Routing detected') : ''].join('')),
			E('p', {}, reasons[s.conflict || s.unknown] || (active && !s.acl_verified ? reasons.acl : '')),
			form, action
		]);
	}
});
