// SPDX-License-Identifier: Apache-2.0
const assert = require('node:assert/strict');
const fs = require('node:fs');
const view = fs.readFileSync(__dirname + '/../luci-app-netbird/htdocs/luci-static/resources/view/netbird/management.js', 'utf8');
const source = view.slice(0, view.indexOf('return baseclass.extend(')) + 'return install;';
const create = {
	remove: [], policy: {device:'mesh0'},
	sections: {nb_guard:{type:'include', values:{path:'fixture.nft'}}, nb_local:{type:'zone', values:{device:['mesh0']}}}
};

async function run(scenario) {
	const deleting = ['exit','delete-error','delete-mixed'].includes(scenario);
	const interrupted = /-(error|mixed)$/.test(scenario);
	const plan = deleting ? {remove:['nb_guard','nb_local'], sections:{}} : create;
	const calls = [];
	let modal, staged = 0, notification;
	const rpc = {declare: ({method}) => async (...args) => {
		calls.push(method);
		if (method === 'changes') {
			if (scenario === 'pending') return {changes:{network:[['set', 'lan']]}};
			if (!staged) return {changes:{}};
			const firewall = deleting
				? [['remove','nb_guard'], ['remove','nb_local']]
				: [['set','nb_guard','include'], ['set','nb_guard','path','fixture.nft'],
					['set','nb_local','zone'], ['list-add','nb_local','device','mesh0']];
			if (interrupted) {
				firewall.splice(deleting ? 1 : 2);
				if (scenario.endsWith('-mixed')) firewall.push(['set','wan','input','DROP']);
			}
			if (scenario === 'list') firewall[3][3] = 'other';
			if (scenario === 'overwrite') firewall[1][3] = 'other.nft';
			if (scenario === 'same') firewall.push(['set','nb_guard','enabled','0']);
			if (scenario === 'race') firewall.push(['set','wan','input','DROP']);
			return {changes:{firewall}};
		}
		if (method === 'prepare_management') return {ok:true, data:plan};
		if (method === 'arm_management') {
			assert.deepEqual(args, [deleting ? '' : 'fixture.nft']);
			return {ok:true, data:{armed:scenario !== 'unarmed'}};
		}
		if (method === 'add' || method === 'delete') {
			if (interrupted && staged === 1) throw new Error('RPC failed');
			staged++;
		}
		if (method === 'revert') assert.deepEqual(args, ['firewall']);
		if (method === 'apply') assert.deepEqual(args, [true,90]);
		if (method === 'get_automation_status')
			return {ok:true, data:{rules_active:scenario !== 'exit', mode:'unmanaged', conflict:scenario === 'exit' ? 'offload' : null, acl_verified:scenario !== 'acl', fragment:'fixture.nft'}};
	}};
	const ui = {
		createHandlerFn: (_, fn) => fn, hideModal() {}, addNotification(_, text) { notification = text; },
		showModal: (_, content) => { modal = content; }
	};
	const install = Function('rpc','ui','window','location','E','_', source)(
		rpc,ui,{setTimeout: fn => fn()},{reload() {}},(tag, props, content) => tag === 'button' ? props : content, s => s);
	await install([],plan);
	assert(!calls.includes('confirm'));
	if (interrupted) {
		assert.equal(calls.filter(m => m === (deleting ? 'delete' : 'add')).length, 2);
		assert(!calls.includes('apply') && !calls.includes('rollback'));
		if (scenario.endsWith('-mixed')) {
			assert(!calls.includes('revert') && !calls.includes('release_management'));
			assert.match(notification, /Review them before applying/);
		} else {
			assert.equal(calls.filter(m => m === 'revert').length, 1);
			assert.equal(notification, 'RPC failed');
			if (!deleting) assert(calls.indexOf('release_management') > calls.indexOf('revert'));
		}
	} else if (['pending','race','list','overwrite','same'].includes(scenario)) {
		assert(!calls.includes('apply') && !calls.includes('revert'));
	} else if (scenario === 'unarmed') {
		assert(!calls.includes('apply') && calls.includes('revert'));
	} else if (scenario === 'acl') {
		assert(calls.includes('rollback'));
	} else {
		assert(calls.includes('apply') && calls.includes('arm_management'));
		const action = scenario === 'exit' ? 'confirm' : scenario;
		await modal[action === 'confirm' ? 3 : 1].click();
		assert(calls.includes(action));
	}
}
Promise.all(['pending','race','list','overwrite','same','unarmed','acl','confirm','rollback','exit',
	'add-error','delete-error','add-mixed','delete-mixed'].map(run)).then(() => console.log('Management UI OK'));
