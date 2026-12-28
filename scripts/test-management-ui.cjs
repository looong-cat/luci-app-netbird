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
	const plan = scenario === 'exit' ? {remove:['nb_guard','nb_local'], sections:{}} : create;
	const calls = [];
	let modal, staged = false;
	const rpc = {declare: ({method}) => async (...args) => {
		calls.push(method);
		if (method === 'changes') {
			if (scenario === 'pending') return {changes:{network:[['set', 'lan']]}};
			if (!staged) return {changes:{}};
			const firewall = scenario === 'exit'
				? [['remove','nb_guard'], ['remove','nb_local']]
				: [['set','nb_guard','include'], ['set','nb_guard','path','fixture.nft'],
					['set','nb_local','zone'], ['list-add','nb_local','device','mesh0']];
			if (scenario === 'list') firewall[3][3] = 'other';
			if (scenario === 'overwrite') firewall[1][3] = 'other.nft';
			if (scenario === 'same') firewall.push(['set','nb_guard','enabled','0']);
			if (scenario === 'race') firewall.push(['set','wan','input','DROP']);
			return {changes:{firewall}};
		}
		if (method === 'prepare_management') return {ok:true, data:plan};
		if (method === 'add' || method === 'delete') staged = true;
		if (method === 'apply') assert.deepEqual(args, [true,90]);
		if (method === 'get_automation_status')
			return {ok:true, data:{rules_active:scenario !== 'exit', mode:'unmanaged', conflict:scenario === 'exit' ? 'offload' : null, acl_verified:scenario !== 'acl', fragment:'fixture.nft'}};
	}};
	const ui = {
		createHandlerFn: (_, fn) => fn, hideModal() {}, addNotification() {},
		showModal: (_, content) => { modal = content; }
	};
	const install = Function('rpc','ui','window','location','E','_', source)(
		rpc,ui,{setTimeout: fn => fn()},{reload() {}},(_, props) => props, s => s);
	await install([],plan);
	assert(!calls.includes('confirm'));
	if (['pending','race','list','overwrite','same'].includes(scenario)) {
		assert(!calls.includes('apply') && !calls.includes('revert'));
	} else if (scenario === 'acl') {
		assert(calls.includes('rollback'));
	} else {
		assert(calls.includes('apply'));
		const action = scenario === 'exit' ? 'confirm' : scenario;
		await modal[action === 'confirm' ? 3 : 1].click();
		assert(calls.includes(action));
	}
}
Promise.all(['pending','race','list','overwrite','same','acl','confirm','rollback','exit'].map(run)).then(() => console.log('Management UI OK'));
