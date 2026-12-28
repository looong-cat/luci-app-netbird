// SPDX-License-Identifier: Apache-2.0
const assert = require('node:assert/strict');
const fs = require('node:fs');
const view = fs.readFileSync(__dirname + '/../luci-app-netbird/htdocs/luci-static/resources/view/netbird/management.js', 'utf8');
const source = view.slice(0, view.indexOf('return baseclass.extend(')) + 'return install;';
const plan = {
	remove: [], policy: {device:'mesh0'},
	sections: {nb_guard:{type:'include', values:{path:'fixture.nft'}}}
};

async function run(scenario) {
	const calls = [];
	let modal, staged = false;
	const rpc = {declare: ({method}) => async (...args) => {
		calls.push(method);
		if (method === 'changes') {
			if (scenario === 'pending') return {changes:{network:[['set', 'lan']]}};
			if (!staged) return {changes:{}};
			const firewall = [['add','nb_guard','include']];
			if (scenario === 'race') firewall.push(['set','wan','input','DROP']);
			return {changes:{firewall}};
		}
		if (method === 'prepare_management') return {ok:true, data:plan};
		if (method === 'add') staged = true;
		if (method === 'apply') assert.deepEqual(args, [true,90]);
		if (method === 'get_automation_status')
			return {ok:true, data:{rules_active:true, acl_verified:scenario !== 'acl', fragment:'fixture.nft'}};
	}};
	const ui = {
		createHandlerFn: (_, fn) => fn, hideModal() {}, addNotification() {},
		showModal: (_, content) => { modal = content; }
	};
	const install = Function('rpc','ui','window','location','E','_', source)(
		rpc,ui,{setTimeout: fn => fn()},{reload() {}},(_, props) => props, s => s);
	await install([],plan);
	assert(!calls.includes('confirm'));
	if (scenario === 'pending' || scenario === 'race') {
		assert(!calls.includes('apply') && !calls.includes('revert'));
	} else if (scenario === 'acl') {
		assert(calls.includes('rollback'));
	} else {
		assert(calls.includes('apply'));
		await modal[scenario === 'confirm' ? 3 : 1].click();
		assert(calls.includes(scenario));
	}
}
Promise.all(['pending','race','acl','confirm','rollback'].map(run)).then(() => console.log('Management UI OK'));
