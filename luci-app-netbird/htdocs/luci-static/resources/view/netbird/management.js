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
	acl: _('An independent NetBird input ACL is required for each address family.'),
	address: _('Verify the local addresses on the NetBird device.'),
	provider: _('The selected NetBird client must be running and verified.'),
	device: _('The NetBird device is absent.'),
	fw4: _('An active firewall4 ruleset is required.'),
	pending: _('Finish pending changes or client recovery first.'),
	offload: _('Offloaded connections may bypass new restrictions. Disable offloading and drain existing flows first.'),
	candidate: _('The proposed firewall rules failed validation.'),
	runtime: _('The loaded rules could not be verified.'),
	rename: _('The protected device name has changed.'),
	manual: _('A manual NetBird firewall policy was detected.'),
	ownership: _('The existing policy or fragment was modified.'),
	zone: _('Another zone already uses this device.'),
	routing: _('Remove routing before enabling management access.')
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

function sleep(ms) { return new Promise(function(resolve) { window.setTimeout(resolve, ms); }); }

async function verify(plan) {
	var s = read(await status());
	if (s.conflict || (plan.policy
		? !s.rules_active || !s.acl_verified || s.fragment !== plan.sections.nb_guard.values.path
		: s.mode !== 'unmanaged' || s.rules_active !== false))
		throw new Error(reasons.runtime);
}

// Only use the current LuCI session. rpcd keeps the rollback deadline even
// when the browser disappears. Never confirm based on connectivity polling.
async function install(args, shown) {
	var staged = false, applied = false, delta, plan;
	function ownChanges(list) {
		return Array.isArray(list) && list.length && list.every(function(change) {
			return plan.remove.indexOf(change[1]) >= 0 ||
				Object.prototype.hasOwnProperty.call(plan.sections, change[1]);
		});
	}
	async function discard() {
		if (applied) await rollback();
		var now = (await changes()).changes || {};
		if (staged && ownChanges(now.firewall) && (!delta || JSON.stringify(now.firewall) === delta))
			await revert('firewall');
		if (plan && plan.policy) await release(plan.sections.nb_guard.values.path);
	}
	try {
		if (Object.keys((await changes()).changes || {}).length) throw new Error(reasons.pending);
		plan = read(await prepare.apply(null, args));
		if (plan.unchanged || plan.previous !== shown.previous || plan.dnat !== shown.dnat || plan.includes !== shown.includes || diff(plan) !== diff(shown))
			throw new Error(reasons.pending);
		if (Object.keys((await changes()).changes || {}).length) throw new Error(reasons.pending);
		for (var name of plan.remove) {
			await remove('firewall', name);
			staged = true;
		}
		for (var key of Object.keys(plan.sections)) {
			var s = plan.sections[key];
			await add('firewall', s.type, key, s.values);
			staged = true;
		}
		var pending = (await changes()).changes || {};
		delta = JSON.stringify(pending.firewall);
		if (!ownChanges(pending.firewall) || Object.keys(pending).length !== 1)
			throw new Error(reasons.pending);
		await apply(true, 90);
		applied = true;
		for (var i = 0; i < 10; i++) {
			await sleep(1000);
			try { await verify(plan); break; }
			catch (e) { if (i === 9) throw e; }
		}
		ui.showModal(_('Verify access'), [
			E('p', {}, _('Open a new SSH or web connection now. Confirm here only if it works. Otherwise rpcd rolls back 90 seconds after applying.')),
			button(_('Roll back'), async function() {
				try { await discard(); location.reload();
				} catch (e) { notify(e); }
			}), ' ',
			button(_('New connection works'), async function() {
				try {
					await verify(plan);
					await confirm();
					if (plan.previous) await release(plan.previous);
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
		var labels = [_('Local NetBird addresses'), _('Trusted TCP sources (IP or CIDR)'), _('TCP ports'), _('Echo sources (IP or CIDR)')];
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
			E('option', { value: 'management_only', disabled: s.fw4 ? null : '' }, _('Router management only')),
			E('option', { value: 'routing', disabled: active ? '' : null }, _('Routing'))
		]);
		select.value = s.mode || 'unmanaged';
		var action = button(_('Preview changes'), async function() {
			var args = [select.value].concat(fields.map(function(k) { return controls[k].value; }));
			try {
				var plan = read(await preview.apply(null, args));
				if (plan.unchanged) return ui.addNotification(null, E('p', {}, _('No changes.')), 'info');
				ui.showModal(_('Preview changes'), [
					E('p', {}, plan.policy ? _('Only listed sources may reach this router. Transit is blocked in both directions. Empty lists deny access.')
						: _('Removing the policy also removes the input and transit restrictions.')),
					E('p', {}, _('This session may disconnect. Keep independent access available.')),
					E('p', {}, [plan.device || reasons.device, _('Includes: %d').format(plan.includes), plan.dnat ? _('DNAT detected') : ''].join(' ')),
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
				' · ', _('Includes: %d').format(s.includes || 0), s.dnat ? ' · ' + _('DNAT detected') : '',
				s.routing ? ' · ' + _('Routing detected') : ''].join('')),
			E('p', {}, reasons[s.conflict || s.unknown] || (active && !s.acl_verified ? reasons.acl : '')),
			form, action
		]);
	}
});
