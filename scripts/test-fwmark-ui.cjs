#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const app = path.join(__dirname, '../luci-app-netbird');
const view = fs.readFileSync(path.join(app, 'htdocs/luci-static/resources/view/netbird/settings.js'), 'utf8');
const copy = view.slice(view.indexOf('function firewallMarkStatus('), view.indexOf('return view.extend(')) +
	view.slice(view.indexOf("s.tab('advanced'"), view.indexOf('// 标准 Save & Apply'));
const messages = new Set(Array.from(copy.matchAll(/_\('([^']+)'\)/g), match => match[1]));
assert(messages.has('Fwmark base') && messages.has('Change fwmark base?'));

function placeholders(text) {
	return text.match(/%[ds]/g) || [];
}

for (const file of ['templates/netbird.pot', 'ru/netbird.po', 'zh_Hans/netbird.po']) {
	const catalog = fs.readFileSync(path.join(app, 'po', file), 'utf8');
	const entries = Array.from(catalog.matchAll(/^msgid ("[^"\\]*(?:\\.[^"\\]*)*")\nmsgstr ("[^"\\]*(?:\\.[^"\\]*)*")$/gm));
	for (const message of messages) {
		const matches = entries.filter(entry => JSON.parse(entry[1]) === message);
		assert.equal(matches.length, 1, `${file}: ${message}`);
		const translation = JSON.parse(matches[0][2]);
		if (!file.endsWith('.pot')) {
			assert(translation, `${file}: missing translation for ${message}`);
			assert.deepEqual(placeholders(translation), placeholders(message), `${file}: placeholders in ${message}`);
		}
	}
}

console.log('Fwmark UI strings and placeholders match the POT, Russian and Simplified Chinese catalogs.');
