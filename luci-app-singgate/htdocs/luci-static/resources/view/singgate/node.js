// Copyright (C) 2026 COFFEELB
// SPDX-License-Identifier: GPL-3.0-only

'use strict';
'require dom';
'require form';
'require rpc';
'require uci';
'require ui';
'require view';

const checkNodes = rpc.declare({
	object: 'singgate',
	method: 'check_nodes',
	params: [ 'payload' ],
	reject: true
});

const NODE_CSS = `
.singgate-node-toolbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; padding: 6px 0 10px; }
.singgate-node-summary { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; }
.singgate-node-meta { font-size: 12px; color: #6b7280; }
.singgate-pill { display: inline-flex; align-items: center; gap: 6px; padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }
.singgate-pill.active { color: #15803d; background: rgba(22, 163, 74, .14); }
.singgate-pill.proto { color: #1d4ed8; background: rgba(37, 99, 235, .12); text-transform: uppercase; }
.singgate-pill.muted { color: #6b7280; background: rgba(107, 114, 128, .12); }
.singgate-dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; }
.singgate-dot.success { background: #16a34a; }
.singgate-dot.muted { background: #9ca3af; }
html[data-darkmode="true"] .singgate-node-meta { color: #9ca3af; }
html[data-darkmode="true"] .singgate-pill.active { color: #4ade80; background: rgba(74, 222, 128, .18); }
html[data-darkmode="true"] .singgate-pill.proto { color: #93c5fd; background: rgba(59, 130, 246, .2); }
html[data-darkmode="true"] .singgate-pill.muted { color: #9ca3af; background: rgba(156, 163, 175, .16); }
`;

const PROTO_LABELS = {
	hysteria2: 'Hysteria2',
	vless: 'VLESS',
	trojan: 'Trojan',
	shadowsocks: 'Shadowsocks',
	tuic: 'TUIC',
	anytls: 'AnyTLS',
	socks: 'SOCKS',
	http: 'HTTP',
	raw: 'Raw JSON'
};

const SS_METHODS = [
	'2022-blake3-aes-128-gcm',
	'2022-blake3-aes-256-gcm',
	'2022-blake3-chacha20-poly1305',
	'aes-256-gcm',
	'aes-128-gcm',
	'chacha20-ietf-poly1305',
	'xchacha20-ietf-poly1305',
	'none'
];

const UTLS_FPS = [ 'chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq', 'random', 'randomized' ];
const HISTORY_STORAGE_KEY = 'singgate_node_history_v1';
const HISTORY_MAX_ITEMS = 15;
const HISTORY_FIELDS = new Set([
	'label', 'server', 'server_port', 'uuid', 'username',
	'up_mbps', 'down_mbps', 'ws_path', 'ws_host', 'grpc_service_name',
	'httpupgrade_path', 'httpupgrade_host', 'tls_sni', 'tls_alpn',
	'reality_public_key', 'reality_short_id',
	'idle_session_check_interval', 'idle_session_timeout', 'min_idle_session'
]);
const FIELD_PRESETS = {
	server_port: [ '443', '8443', '2053', '2083', '2087', '2096', '80' ],
	ws_path: [ '/' ],
	httpupgrade_path: [ '/' ],
	tls_alpn: [ 'h3', 'h2,http/1.1' ]
};

function readHistoryStore() {
	try {
		const parsed = JSON.parse(localStorage.getItem(HISTORY_STORAGE_KEY) || '{}');
		return (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) ? parsed : {};
	} catch (e) {
		return {};
	}
}

function writeHistoryStore(store) {
	try {
		localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(store));
	} catch (e) {}
}

function pushFieldValues(store, sec, toFront) {
	if (!sec || typeof sec !== 'object')
		return;
	for (const field of HISTORY_FIELDS) {
		const raw = sec[field];
		const val = (raw != null) ? String(raw).trim() : '';
		if (!val)
			continue;
		const list = Array.isArray(store[field]) ? store[field].filter(v => v && v !== val) : [];
		if (toFront)
			list.unshift(val);
		else if (!list.includes(val))
			list.push(val);
		store[field] = list.slice(0, HISTORY_MAX_ITEMS);
	}
}

function ensureHistoryDatalist(field) {
	const id = 'singgate-dl-' + field;
	let dl = document.getElementById(id);
	if (!dl) {
		dl = E('datalist', { 'id': id });
		document.body.appendChild(dl);
	}
	const store = readHistoryStore();
	const seen = new Set();
	const values = [];
	for (const v of [ ...(store[field] || []), ...(FIELD_PRESETS[field] || []) ]) {
		const s = String(v || '').trim();
		if (s && !seen.has(s)) {
			seen.add(s);
			values.push(s);
		}
	}
	dom.content(dl, values.map(v => E('option', { 'value': v })));
	return id;
}

function syncHistoryFromUci(prioritySid) {
	const store = readHistoryStore();
	for (const sec of uci.sections('singgate', 'node')) {
		if (sec['.name'] !== prioritySid)
			pushFieldValues(store, sec, false);
	}
	if (prioritySid)
		pushFieldValues(store, uci.get('singgate', prioritySid), true);
	writeHistoryStore(store);
	for (const field of HISTORY_FIELDS) {
		if (document.getElementById('singgate-dl-' + field))
			ensureHistoryDatalist(field);
	}
}

function rpcError(res, fallback) {
	return [ res?.message ? _(res.message) : fallback, res?.detail ].filter(Boolean).join('\n');
}

function decodeBase64Utf8(str) {
	let b64 = String(str || '').trim().replace(/-/g, '+').replace(/_/g, '/');
	while (b64.length % 4)
		b64 += '=';
	const bin = atob(b64);
	return new TextDecoder().decode(Uint8Array.from(bin, c => c.charCodeAt(0)));
}

function safeDecode(s) {
	try {
		return decodeURIComponent(String(s || '').replace(/\+/g, '%20'));
	} catch (e) {
		return String(s || '');
	}
}

function splitHostPort(hostPort) {
	const s = String(hostPort || '').trim();
	const m = s.startsWith('[') ? s.match(/^\[([^\]]+)\]:(\d+)$/) : s.match(/^(.+):(\d+)$/);
	return m ? { host: m[1], port: m[2] } : null;
}

function parseQuery(qs) {
	const out = {};
	for (const pair of (qs ? qs.split('&') : [])) {
		if (!pair) continue;
		const eq = pair.indexOf('=');
		out[safeDecode(eq >= 0 ? pair.slice(0, eq) : pair)] = eq >= 0 ? safeDecode(pair.slice(eq + 1)) : '';
	}
	return out;
}

function applyTransport(node, qVal) {
	const tr = qVal([ 'type', 'transport' ]).toLowerCase();
	if (tr === 'ws' || tr === 'grpc' || tr === 'httpupgrade') {
		node.transport = tr;
		if (tr === 'ws') {
			if (qVal([ 'path' ])) node.ws_path = qVal([ 'path' ]);
			if (qVal([ 'host' ])) node.ws_host = qVal([ 'host' ]);
		} else if (tr === 'grpc') {
			if (qVal([ 'serviceName', 'service_name' ])) node.grpc_service_name = qVal([ 'serviceName', 'service_name' ]);
		} else {
			if (qVal([ 'path' ])) node.httpupgrade_path = qVal([ 'path' ]);
			if (qVal([ 'host' ])) node.httpupgrade_host = qVal([ 'host' ]);
		}
	} else {
		node.transport = 'tcp';
	}
}

function applyTls(node, qVal, defFp) {
	const sni = qVal([ 'sni', 'peer', 'serverName' ]);
	if (sni) node.tls_sni = sni;
	if ([ '1', 'true', 'yes' ].includes(qVal([ 'allowInsecure', 'allow_insecure', 'insecure' ])))
		node.tls_insecure = '1';
	const alpn = qVal([ 'alpn' ]);
	if (alpn) node.tls_alpn = alpn;
	const fp = qVal([ 'fp', 'fingerprint' ]);
	if (fp) {
		node.utls_enabled = '1';
		node.utls_fingerprint = fp;
	} else if (defFp) {
		node.utls_fingerprint = defFp;
	}
}

function parseShareUri(rawLine) {
	const sm = String(rawLine || '').trim().match(/^([a-zA-Z0-9+.-]+):\/\/(.*)$/);
	if (!sm)
		throw new Error(_('Invalid share link format.'));

	const scheme = sm[1].toLowerCase();
	let rest = sm[2];
	const hashIdx = rest.indexOf('#');
	const fragment = hashIdx >= 0 ? safeDecode(rest.slice(hashIdx + 1)).trim() : '';
	if (hashIdx >= 0) rest = rest.slice(0, hashIdx);

	const qIdx = rest.indexOf('?');
	const query = qIdx >= 0 ? parseQuery(rest.slice(qIdx + 1)) : {};
	if (qIdx >= 0) rest = rest.slice(0, qIdx);

	if (scheme === 'ss') {
		const atIdx = rest.indexOf('@');
		let userinfo, hpPart;
		if (atIdx >= 0) {
			userinfo = rest.slice(0, atIdx);
			hpPart = rest.slice(atIdx + 1).replace(/\/+$/, '');
			userinfo = userinfo.includes(':') ? safeDecode(userinfo) : decodeBase64Utf8(userinfo);
		} else {
			const decoded = decodeBase64Utf8(rest.replace(/\/+$/, ''));
			const dAt = decoded.lastIndexOf('@');
			if (dAt < 0) throw new Error(_('Invalid Shadowsocks link.'));
			userinfo = decoded.slice(0, dAt);
			hpPart = decoded.slice(dAt + 1);
		}
		const colon = userinfo.indexOf(':');
		if (colon <= 0) throw new Error(_('Invalid Shadowsocks credentials.'));
		const hp = splitHostPort(hpPart);
		if (!hp) throw new Error(_('Invalid Shadowsocks server address.'));
		return {
			type: 'shadowsocks',
			label: fragment || `${hp.host}:${hp.port}`,
			server: hp.host,
			server_port: hp.port,
			method: userinfo.slice(0, colon),
			password: userinfo.slice(colon + 1)
		};
	}

	const atIdx = rest.lastIndexOf('@');
	if (atIdx < 0 && scheme !== 'socks' && scheme !== 'socks5')
		throw new Error(_('Missing server credentials in link.'));

	const userinfo = atIdx >= 0 ? rest.slice(0, atIdx) : '';
	const hp = splitHostPort((atIdx >= 0 ? rest.slice(atIdx + 1) : rest).replace(/\/+$/, ''));
	if (!hp)
		throw new Error(_('Invalid server address or port.'));

	const qVal = (keys) => keys.map(k => query[k]).find(v => v != null && v !== '') || '';
	const isTruthy = (v) => [ '1', 'true', 'yes' ].includes(v);
	const makeNode = (type, extra) => Object.assign({
		type,
		label: fragment || `${hp.host}:${hp.port}`,
		server: hp.host,
		server_port: hp.port
	}, extra);

	if (scheme === 'hy2' || scheme === 'hysteria2') {
		const password = safeDecode(userinfo) || qVal([ 'password', 'auth' ]);
		if (!password) throw new Error(_('Missing Hysteria2 password.'));
		const node = makeNode('hysteria2', { password });
		applyTls(node, qVal);
		if (qVal([ 'obfs' ]).toLowerCase() === 'salamander' && qVal([ 'obfs-password' ])) {
			node.obfs_type = 'salamander';
			node.obfs_password = qVal([ 'obfs-password' ]);
		}
		const up = qVal([ 'upmbps', 'up' ]).replace(/\D+/g, '');
		const down = qVal([ 'downmbps', 'down' ]).replace(/\D+/g, '');
		if (up) node.up_mbps = up;
		if (down) node.down_mbps = down;
		return node;
	}

	if (scheme === 'vless') {
		const uuid = safeDecode(userinfo);
		if (!uuid) throw new Error(_('Missing VLESS UUID.'));
		const node = makeNode('vless', { uuid });
		if (qVal([ 'flow' ])) node.flow = qVal([ 'flow' ]);
		if (qVal([ 'packetEncoding', 'packet_encoding' ])) node.packet_encoding = qVal([ 'packetEncoding', 'packet_encoding' ]);
		applyTransport(node, qVal);
		const sec = qVal([ 'security' ]).toLowerCase();
		if (sec === 'reality' || qVal([ 'pbk', 'publicKey' ])) {
			node.security = 'reality';
			node.reality_public_key = qVal([ 'pbk', 'publicKey' ]);
			if (qVal([ 'sid', 'shortId' ])) node.reality_short_id = qVal([ 'sid', 'shortId' ]);
			applyTls(node, qVal, 'chrome');
			delete node.utls_enabled;
		} else if (sec === 'tls') {
			node.security = 'tls';
			applyTls(node, qVal);
		} else {
			node.security = 'none';
		}
		return node;
	}

	if (scheme === 'trojan') {
		const password = safeDecode(userinfo);
		if (!password) throw new Error(_('Missing Trojan password.'));
		const node = makeNode('trojan', { password });
		applyTransport(node, qVal);
		node.security = qVal([ 'security' ]).toLowerCase() === 'none' ? 'none' : 'tls';
		if (node.security === 'tls') applyTls(node, qVal);
		return node;
	}

	if (scheme === 'tuic') {
		const colon = userinfo.indexOf(':');
		const uuid = safeDecode(colon >= 0 ? userinfo.slice(0, colon) : userinfo);
		if (!uuid) throw new Error(_('Missing TUIC UUID.'));
		const node = makeNode('tuic', { uuid });
		if (colon >= 0 && userinfo.slice(colon + 1)) node.password = safeDecode(userinfo.slice(colon + 1));
		if (qVal([ 'congestion_control', 'congestion' ])) node.congestion_control = qVal([ 'congestion_control', 'congestion' ]);
		if (qVal([ 'udp_relay_mode' ])) node.udp_relay_mode = qVal([ 'udp_relay_mode' ]);
		if (isTruthy(qVal([ 'zero_rtt_handshake', '0rtt' ]))) node.zero_rtt_handshake = '1';
		applyTls(node, qVal);
		return node;
	}

	if (scheme === 'anytls') {
		const password = safeDecode(userinfo);
		if (!password) throw new Error(_('Missing AnyTLS password.'));
		const node = makeNode('anytls', { password });
		applyTls(node, qVal);
		return node;
	}

	if (scheme === 'socks' || scheme === 'socks5') {
		let cred = userinfo;
		if (cred && !cred.includes(':')) {
			try { cred = decodeBase64Utf8(cred); } catch (e) { cred = safeDecode(cred); }
		} else {
			cred = safeDecode(cred);
		}
		const colon = cred.indexOf(':');
		const node = makeNode('socks', { socks_version: '5' });
		if (cred) {
			node.username = colon >= 0 ? cred.slice(0, colon) : cred;
			if (colon >= 0) node.password = cred.slice(colon + 1);
		}
		return node;
	}

	throw new Error(_('Unsupported link scheme: %s').format(scheme));
}

function nodeSummary(sec) {
	const t = (sec?.type || '').toLowerCase();
	if (t === 'raw') {
		try {
			const obj = JSON.parse(String(sec?.raw_json || ''));
			if (!obj || typeof obj !== 'object')
				return { endpoint: '—', summary: 'raw' };
			const p = Array.isArray(obj.peers) ? obj.peers[0] : null;
			const ep = obj.server ? `${obj.server}${obj.server_port ? ':' + obj.server_port : ''}`
				: p?.address ? `${p.address}${p.port ? ':' + p.port : ''}` : '—';
			return { endpoint: ep, summary: obj.type ? `raw · ${obj.type}` : 'raw' };
		} catch (e) {
			return { endpoint: '—', summary: 'raw' };
		}
	}

	const endpoint = sec?.server ? `${sec.server}${sec.server_port ? ':' + sec.server_port : ''}` : '—';
	const parts = [];
	if (t === 'vless' || t === 'trojan') {
		parts.push(sec.transport || 'tcp');
		parts.push(t === 'vless' ? (sec.security || 'none') : (sec.security === 'none' ? 'none' : 'tls'));
	} else if (t === 'hysteria2') {
		if (sec.obfs_type === 'salamander') parts.push('salamander');
		parts.push('tls');
	} else if (t === 'tuic') {
		if (sec.congestion_control) parts.push(sec.congestion_control);
		parts.push('tls');
	} else if (t === 'anytls') {
		parts.push('tls');
	} else if (t === 'http') {
		parts.push(sec.tls === '1' ? 'https' : 'http');
	} else if (t === 'socks') {
		parts.push('socks' + (sec.socks_version || '5'));
	} else if (t === 'shadowsocks' && sec.method) {
		parts.push(sec.method);
	}
	return { endpoint, summary: parts.join(' · ') || '—' };
}

return view.extend({
	load() {
		return uci.load('singgate');
	},

	render() {
		const m = new form.Map('singgate');
		const getActiveId = () => uci.get('singgate', 'config', 'active_node') || 'disabled';
		const summaryEl = E('div', { 'class': 'singgate-node-summary' });

		const refreshActiveUI = () => {
			const total = uci.sections('singgate', 'node').length;
			const activeId = getActiveId();
			const activeSec = (activeId && activeId !== 'disabled') ? uci.get('singgate', activeId) : null;
			if (activeSec && activeSec['.type'] === 'node') {
				const proto = PROTO_LABELS[(activeSec.type || '').toLowerCase()] || activeSec.type || '';
				const meta = [ proto, _('Total %d node(s)').format(total) ].filter(Boolean).join(' · ');
				dom.content(summaryEl, [
					E('span', { 'class': 'singgate-pill active' }, [
						E('span', { 'class': 'singgate-dot success' }),
						_('Current: %s').format(activeSec.label || activeId)
					]),
					E('span', { 'class': 'singgate-node-meta' }, meta)
				]);
			} else {
				dom.content(summaryEl, [
					E('span', { 'class': 'singgate-pill muted' }, [
						E('span', { 'class': 'singgate-dot muted' }),
						_('Disabled')
					]),
					E('span', { 'class': 'singgate-node-meta' }, '%s · %s'.format(_('No active node'), _('Total %d node(s)').format(total)))
				]);
			}
		};

		const importBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-add',
			'click': () => {
				const errEl = E('p', { 'style': 'color:#dc2626; white-space:pre-wrap; display:none' });
				const ta = E('textarea', {
					'class': 'cbi-input-textarea',
					'rows': 8,
					'placeholder': 'vless://...\nhy2://...\ntrojan://...\nss://...\ntuic://...\nanytls://...\nsocks5://...',
					'style': 'width:100%; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px'
				});
				ui.showModal(_('Import share links'), [
					E('p', {}, _('Paste one or more share links (one per line). Local parsing only; click Save & Apply after importing.')),
					ta,
					errEl,
					E('div', { 'class': 'right' }, [
						E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, _('Cancel')),
						' ',
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-positive',
							'click': async () => {
								const lines = String(ta.value || '').split(/\r?\n/).map(l => l.trim()).filter(Boolean);
								if (!lines.length) {
									errEl.textContent = _('Paste at least one share link.');
									errEl.style.display = '';
									return;
								}
								const parsedNodes = [];
								const errors = [];
								lines.forEach((line, idx) => {
									try { parsedNodes.push(parseShareUri(line)); }
									catch (e) { errors.push(_('Line %d: %s').format(idx + 1, e.message)); }
								});
								if (errors.length) {
									errEl.textContent = errors.join('\n');
									errEl.style.display = '';
									return;
								}
								for (const node of parsedNodes) {
									const sid = uci.add('singgate', 'node');
									for (const [ k, v ] of Object.entries(node))
										uci.set('singgate', sid, k, v);
								}
								await uci.save();
								ui.hideModal();
								await m.render();
								ui.addNotification(null, E('p', _('Imported %d node(s). Click Save & Apply to save permanently.').format(parsedNodes.length)), 'info');
							}
						}, _('Import'))
					])
				]);
			}
		}, _('Import share links'));

		const toolbarEl = E('div', { 'class': 'singgate-node-toolbar' }, [
			summaryEl,
			E('div', {}, [ importBtn ])
		]);

		const s = m.section(form.GridSection, 'node', _('Nodes'));
		s.anonymous = true;
		s.addremove = true;
		s.sortable = true;
		s.cloneable = true;
		s.nodescriptions = true;
		s.modaltitle = (section_id) => {
			const lbl = uci.get('singgate', section_id, 'label');
			return lbl ? _('Edit node: %s').format(lbl) : _('Node configuration');
		};

		const origRenderContents = s.renderContents;
		s.renderContents = function(cfgsections, nodes) {
			syncHistoryFromUci();
			const sectionEl = origRenderContents.call(this, cfgsections, nodes);
			if (!sectionEl.querySelector('.singgate-node-style'))
				sectionEl.insertBefore(E('style', { 'class': 'singgate-node-style' }, [ NODE_CSS ]), sectionEl.firstChild);
			const tableEl = sectionEl.querySelector('.cbi-section-table');
			if (tableEl)
				sectionEl.insertBefore(toolbarEl, tableEl);
			else
				sectionEl.appendChild(toolbarEl);
			refreshActiveUI();
			return sectionEl;
		};

		const origModalSave = s.handleModalSave;
		s.handleModalSave = function(modalMap, ev) {
			const sid = modalMap?.section;
			return Promise.resolve(origModalSave.call(this, modalMap, ev)).then(res => {
				if (sid)
					syncHistoryFromUci(sid);
				return res;
			});
		};

		const origRemove = s.handleRemove;
		s.handleRemove = function(section_id, ev) {
			return Promise.resolve(origRemove.call(this, section_id, ev)).then(res => {
				if (getActiveId() === section_id)
					uci.set('singgate', 'config', 'active_node', 'disabled');
				refreshActiveUI();
				return res;
			});
		};

		const addOpt = (cls, name, title, desc, cfg) => {
			const opt = desc ? s.option(cls, name, title, desc) : s.option(cls, name, title);
			if (cfg?.modalonly !== undefined) opt.modalonly = cfg.modalonly;
			if (cfg?.rmempty !== undefined) opt.rmempty = cfg.rmempty;
			if (cfg?.optional !== undefined) opt.optional = cfg.optional;
			if (cfg?.default !== undefined) opt.default = cfg.default;
			if (cfg?.datatype) opt.datatype = cfg.datatype;
			if (cfg?.placeholder) opt.placeholder = cfg.placeholder;
			if (cfg?.password) opt.password = true;
			if (cfg?.ucioption) opt.ucioption = cfg.ucioption;
			if (cfg?.values) {
				for (const item of cfg.values)
					Array.isArray(item) ? opt.value(item[0], item[1]) : opt.value(item);
			}
			if (cfg?.depends) {
				for (const d of cfg.depends)
					Array.isArray(d) ? opt.depends(d[0], d[1]) : opt.depends(d);
			}
			if (cls === form.Value) {
				if (cfg?.password) {
					opt.renderWidget = function(section_id, option_index, cfgvalue) {
						return Promise.resolve(form.Value.prototype.renderWidget.call(this, section_id, option_index, cfgvalue)).then(el => {
							const input = el?.querySelector?.('input');
							if (input)
								input.setAttribute('autocomplete', 'new-password');
							return el;
						});
					};
				} else if (HISTORY_FIELDS.has(name)) {
					opt.renderWidget = function(section_id, option_index, cfgvalue) {
						return Promise.resolve(form.Value.prototype.renderWidget.call(this, section_id, option_index, cfgvalue)).then(el => {
							const input = el?.querySelector?.('input.cbi-input-text');
							if (input) {
								input.setAttribute('name', 'singgate_node_' + name);
								input.setAttribute('autocomplete', 'on');
								input.setAttribute('list', ensureHistoryDatalist(name));
							}
							return el;
						});
					};
				}
			}
			return opt;
		};

		let o;
		addOpt(form.Value, 'label', _('Name'), null, { rmempty: false, placeholder: _('My Node') });

		o = addOpt(form.ListValue, 'type', _('Protocol'), null, {
			rmempty: false, default: 'vless', values: Object.entries(PROTO_LABELS)
		});
		o.textvalue = (section_id) => {
			const t = (uci.get('singgate', section_id, 'type') || '').toLowerCase();
			return E('span', { 'class': 'singgate-pill proto' }, PROTO_LABELS[t] || t || '—');
		};

		addOpt(form.DummyValue, '_endpoint', _('Server & port'), null, { modalonly: false })
			.textvalue = (sid) => nodeSummary(uci.get('singgate', sid)).endpoint;

		addOpt(form.DummyValue, '_summary', _('Transport / Security'), null, { modalonly: false })
			.textvalue = (sid) => nodeSummary(uci.get('singgate', sid)).summary;

		const nonRaw = /^(hysteria2|vless|trojan|shadowsocks|tuic|anytls|socks|http)$/;
		addOpt(form.Value, 'server', _('Server address'), null, {
			modalonly: true, rmempty: false, datatype: 'host', depends: [[ 'type', nonRaw ]]
		});
		addOpt(form.Value, 'server_port', _('Server port'), null, {
			modalonly: true, rmempty: false, default: '443', datatype: 'port', placeholder: '443', depends: [[ 'type', nonRaw ]]
		});
		addOpt(form.Value, 'uuid', _('UUID'), null, {
			modalonly: true, rmempty: false, depends: [[ 'type', /^(vless|tuic)$/ ]]
		});
		addOpt(form.ListValue, 'method', _('Encryption method'), null, {
			modalonly: true, rmempty: false, default: '2022-blake3-aes-128-gcm',
			values: SS_METHODS, depends: [[ 'type', 'shadowsocks' ]]
		});
		addOpt(form.ListValue, 'socks_version', _('SOCKS version'), null, {
			modalonly: true, default: '5',
			values: [[ '5', 'SOCKS5' ], [ '4a', 'SOCKS4a' ], [ '4', 'SOCKS4' ]],
			depends: [[ 'type', 'socks' ]]
		});
		addOpt(form.Value, 'username', _('Username'), null, {
			modalonly: true, optional: true, depends: [[ 'type', /^(socks|http)$/ ]]
		});

		addOpt(form.Value, 'password', _('Password'), null, {
			modalonly: true, password: true, ucioption: 'password', rmempty: false,
			depends: [[ 'type', /^(hysteria2|trojan|shadowsocks|anytls)$/ ]]
		});
		addOpt(form.Value, 'password_opt', _('Password'), null, {
			modalonly: true, password: true, ucioption: 'password', optional: true,
			depends: [[ 'type', /^(tuic|socks|http)$/ ]]
		});

		addOpt(form.ListValue, 'flow', _('Flow'), null, {
			modalonly: true, default: '',
			values: [[ '', _('None') ], [ 'xtls-rprx-vision', 'xtls-rprx-vision' ]],
			depends: [[ 'type', 'vless' ]]
		});
		addOpt(form.ListValue, 'packet_encoding', _('Packet encoding'), null, {
			modalonly: true, default: '',
			values: [[ '', _('Default') ], [ 'xudp', 'xudp' ], [ 'packetaddr', 'packetaddr' ]],
			depends: [[ 'type', 'vless' ]]
		});

		addOpt(form.Value, 'up_mbps', _('Upload bandwidth (Mbps)'), null, {
			modalonly: true, datatype: 'uinteger', placeholder: '80', optional: true, depends: [[ 'type', 'hysteria2' ]]
		});
		addOpt(form.Value, 'down_mbps', _('Download bandwidth (Mbps)'), null, {
			modalonly: true, datatype: 'uinteger', placeholder: '80', optional: true, depends: [[ 'type', 'hysteria2' ]]
		});
		addOpt(form.ListValue, 'obfs_type', _('Obfuscation'), null, {
			modalonly: true, default: '', values: [[ '', _('None') ], [ 'salamander', 'Salamander' ]],
			depends: [[ 'type', 'hysteria2' ]]
		});
		addOpt(form.Value, 'obfs_password', _('Obfuscation password'), null, {
			modalonly: true, password: true, rmempty: false, depends: [{ 'type': 'hysteria2', 'obfs_type': 'salamander' }]
		});

		addOpt(form.ListValue, 'congestion_control', _('Congestion control'), null, {
			modalonly: true, default: 'bbr', values: [ 'cubic', 'bbr', 'new_reno' ], depends: [[ 'type', 'tuic' ]]
		});
		addOpt(form.ListValue, 'udp_relay_mode', _('UDP relay mode'), null, {
			modalonly: true, default: 'native', values: [ 'native', 'quic' ], depends: [[ 'type', 'tuic' ]]
		});
		addOpt(form.Flag, 'zero_rtt_handshake', _('0-RTT handshake'), null, {
			modalonly: true, default: '0', depends: [[ 'type', 'tuic' ]]
		});

		addOpt(form.Value, 'idle_session_check_interval', _('Idle check interval'), null, {
			modalonly: true, placeholder: '30s', optional: true, depends: [[ 'type', 'anytls' ]]
		});
		addOpt(form.Value, 'idle_session_timeout', _('Idle session timeout'), null, {
			modalonly: true, placeholder: '30s', optional: true, depends: [[ 'type', 'anytls' ]]
		});
		addOpt(form.Value, 'min_idle_session', _('Min idle sessions'), null, {
			modalonly: true, datatype: 'uinteger', placeholder: '0', optional: true, depends: [[ 'type', 'anytls' ]]
		});

		addOpt(form.ListValue, 'transport', _('Transport'), null, {
			modalonly: true, default: 'tcp',
			values: [[ 'tcp', 'TCP' ], [ 'ws', 'WebSocket' ], [ 'grpc', 'gRPC' ], [ 'httpupgrade', 'HTTPUpgrade' ]],
			depends: [[ 'type', /^(vless|trojan)$/ ]]
		});
		addOpt(form.Value, 'ws_path', _('WebSocket path'), null, {
			modalonly: true, placeholder: '/', optional: true,
			depends: [{ 'type': /^(vless|trojan)$/, 'transport': 'ws' }]
		});
		addOpt(form.Value, 'ws_host', _('WebSocket Host header'), null, {
			modalonly: true, optional: true,
			depends: [{ 'type': /^(vless|trojan)$/, 'transport': 'ws' }]
		});
		addOpt(form.Value, 'grpc_service_name', _('gRPC service name'), null, {
			modalonly: true, optional: true,
			depends: [{ 'type': /^(vless|trojan)$/, 'transport': 'grpc' }]
		});
		addOpt(form.Value, 'httpupgrade_path', _('HTTPUpgrade path'), null, {
			modalonly: true, placeholder: '/', optional: true,
			depends: [{ 'type': /^(vless|trojan)$/, 'transport': 'httpupgrade' }]
		});
		addOpt(form.Value, 'httpupgrade_host', _('HTTPUpgrade Host'), null, {
			modalonly: true, optional: true,
			depends: [{ 'type': /^(vless|trojan)$/, 'transport': 'httpupgrade' }]
		});

		addOpt(form.ListValue, 'security', _('Transport security'), null, {
			modalonly: true, ucioption: 'security', default: 'tls',
			values: [[ 'none', _('None') ], [ 'tls', 'TLS' ], [ 'reality', 'Reality' ]],
			depends: [[ 'type', 'vless' ]]
		});
		addOpt(form.ListValue, 'security_trojan', _('Transport security'), null, {
			modalonly: true, ucioption: 'security', default: 'tls',
			values: [[ 'tls', 'TLS' ], [ 'none', _('None') ]],
			depends: [[ 'type', 'trojan' ]]
		});
		addOpt(form.Flag, 'tls', _('Enable TLS'), null, {
			modalonly: true, default: '0', depends: [[ 'type', 'http' ]]
		});

		const tlsDeps = [
			[ 'type', /^(hysteria2|tuic|anytls)$/ ],
			{ 'type': 'vless', 'security': 'tls' },
			{ 'type': 'trojan', 'security_trojan': 'tls' }
		];
		addOpt(form.Value, 'tls_sni', _('TLS SNI (server_name)'), null, {
			modalonly: true, optional: true,
			depends: [
				[ 'type', /^(hysteria2|tuic|anytls)$/ ],
				{ 'type': 'vless', 'security': /^(tls|reality)$/ },
				{ 'type': 'trojan', 'security_trojan': 'tls' },
				{ 'type': 'http', 'tls': '1' }
			]
		});
		addOpt(form.Flag, 'tls_insecure', _('Allow insecure TLS'), null, {
			modalonly: true, default: '0',
			depends: [ ...tlsDeps, { 'type': 'http', 'tls': '1' } ]
		});
		addOpt(form.Value, 'tls_alpn', _('ALPN'),
			_('Comma-separated ALPN list, e.g. h3 or h2,http/1.1.'), {
			modalonly: true, optional: true, depends: tlsDeps
		});
		addOpt(form.Flag, 'utls_enabled', _('Enable uTLS'), null, {
			modalonly: true, default: '0',
			depends: [
				[ 'type', 'anytls' ],
				{ 'type': 'vless', 'security': 'tls' },
				{ 'type': 'trojan', 'security_trojan': 'tls' }
			]
		});
		addOpt(form.ListValue, 'utls_fingerprint', _('uTLS fingerprint'), null, {
			modalonly: true, default: 'chrome', values: UTLS_FPS,
			depends: [
				{ 'type': 'vless', 'security': 'reality' },
				{ 'type': 'vless', 'security': 'tls', 'utls_enabled': '1' },
				{ 'type': 'trojan', 'security_trojan': 'tls', 'utls_enabled': '1' },
				{ 'type': 'anytls', 'utls_enabled': '1' }
			]
		});

		addOpt(form.Value, 'reality_public_key', _('Reality Public Key'), null, {
			modalonly: true, rmempty: false, depends: [{ 'type': 'vless', 'security': 'reality' }]
		});
		addOpt(form.Value, 'reality_short_id', _('Reality Short ID'), null, {
			modalonly: true, optional: true, depends: [{ 'type': 'vless', 'security': 'reality' }]
		});

		o = s.option(form.TextValue, 'raw_json', _('Raw Outbound / Endpoint JSON'),
			_('Paste a sing-box outbound or endpoint JSON object (e.g. WireGuard endpoint). "tag" will be overwritten as "main-out" at runtime.'));
		o.modalonly = true;
		o.rmempty = false;
		o.rows = 14;
		o.monospace = true;
		o.depends('type', 'raw');
		o.cfgvalue = (section_id) => {
			const val = uci.get('singgate', section_id, 'raw_json') || '';
			if (!val) return '';
			try { return JSON.stringify(JSON.parse(val), null, 2); }
			catch (e) { return val; }
		};
		o.validate = function(section_id, value) {
			if (!section_id || this.section.formvalue(section_id, 'type') !== 'raw') return true;
			const raw = String(value || '').trim();
			if (!raw) return true;
			let obj;
			try { obj = JSON.parse(raw); }
			catch (e) { return _('Invalid JSON: %s').format(e.message); }
			if (!obj || typeof obj !== 'object' || Array.isArray(obj) || typeof obj.type !== 'string' || !obj.type.trim())
				return _('JSON must be an object with a valid "type" field.');
			const rt = obj.type.trim().toLowerCase();
			if ([ 'direct', 'block', 'dns', 'selector', 'urltest' ].includes(rt) || /-server$/.test(rt))
				return _('Type "%s" cannot be used as a proxy node.').format(rt);
			return true;
		};
		o.write = (section_id, value) => {
			const raw = String(value || '').trim();
			try { uci.set('singgate', section_id, 'raw_json', JSON.stringify(JSON.parse(raw))); }
			catch (e) { uci.set('singgate', section_id, 'raw_json', raw); }
		};

		const validateAllCandidateNodes = async () => {
			const allNodes = Object.fromEntries(uci.sections('singgate', 'node').map(sec => [ sec['.name'], sec ]));
			const activeId = getActiveId();
			const targets = [];
			if (activeId && activeId !== 'disabled') {
				if (!allNodes[activeId])
					throw new Error(_('Selected active node does not exist.'));
				targets.push(activeId);
			}
			for (const ch of ((await uci.changes())?.singgate || [])) {
				const sid = ch?.[1];
				if (sid && allNodes[sid] && !targets.includes(sid))
					targets.push(sid);
			}

			const cfgBase = {
				inbound_mode: uci.get('singgate', 'config', 'inbound_mode') || 'tproxy',
				tproxy_port: uci.get('singgate', 'config', 'tproxy_port') || '7894',
				tun_mtu: uci.get('singgate', 'config', 'tun_mtu') || '9000',
				ipv6_support: uci.get('singgate', 'config', 'ipv6_support') ?? '1',
				log_level: uci.get('singgate', 'config', 'log_level') || 'error',
				panel_enabled: uci.get('singgate', 'config', 'panel_enabled') || '0',
				panel_port: uci.get('singgate', 'config', 'panel_port') || '9091',
				panel_secret: uci.get('singgate', 'config', 'panel_secret') || ''
			};

			for (const sid of targets) {
				const res = await checkNodes(JSON.stringify(Object.assign({}, cfgBase, { node: allNodes[sid] })));
				if (!res?.ok)
					throw new Error('%s: %s'.format(allNodes[sid]?.label || sid, rpcError(res, _('Node validation failed.'))));
			}
		};

		this.handleSave = () => m.save(validateAllCandidateNodes);
		this.handleSaveApply = async (ev, mode) => {
			await this.handleSave(ev);
			ui.changes.apply(mode == '0');
		};

		return m.render();
	}
});
