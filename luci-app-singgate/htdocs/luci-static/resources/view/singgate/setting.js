// Copyright (C) 2026 COFFEELB
// SPDX-License-Identifier: GPL-3.0-only

'use strict';
'require dom';
'require form';
'require poll';
'require rpc';
'require uci';
'require ui';
'require view';
'require tools.firewall as fwtool';

const POLL_INTERVAL = 5;

const getStatus = rpc.declare({ object: 'singgate', method: 'status', reject: true });
const getVersion = rpc.declare({ object: 'singgate', method: 'version', reject: true });
const getHostHints = rpc.declare({ object: 'luci-rpc', method: 'getHostHints', expect: { '': {} } });
const getNetworkDevices = rpc.declare({ object: 'luci-rpc', method: 'getNetworkDevices', expect: { '': {} } });
const dumpInterfaces = rpc.declare({ object: 'network.interface', method: 'dump', expect: { interface: [] } });
const updateCn = rpc.declare({ object: 'singgate', method: 'update_cn', reject: true });
const readDomains = rpc.declare({ object: 'singgate', method: 'read_domains', reject: true });
const saveDomains = rpc.declare({ object: 'singgate', method: 'save_domains', params: [ 'direct', 'proxy' ], reject: true });
const serviceAction = rpc.declare({ object: 'singgate', method: 'service_action', params: [ 'action' ], reject: true });
const checkNodes = rpc.declare({ object: 'singgate', method: 'check_nodes', params: [ 'payload' ], reject: true });

const STATUS_CSS = `
.singgate-status-bar { display: flex; flex-wrap: wrap; gap: 8px 40px; padding: 10px 0; }
.singgate-status-bar .k { font-size: 12px; color: #6b7280; }
.singgate-status-bar .v { font-size: 14px; font-weight: bold; margin-top: 2px; }
html[data-darkmode="true"] .singgate-status-bar .k,
html[data-darkmode="true"] .singgate-text.muted { color: #9ca3af; }
.singgate-dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 6px; }
.singgate-dot.success { background: #16a34a; }
.singgate-dot.danger { background: #dc2626; }
.singgate-dot.muted { background: #9ca3af; }
.singgate-text.success { color: #16a34a; }
.singgate-text.danger { color: #dc2626; }
.singgate-text.muted { color: #6b7280; }
`;

function formatMtime(epoch) {
	const d = new Date(epoch * 1000);
	const pad = (n) => String(n).padStart(2, '0');
	return '%d-%s-%s %s:%s'.format(d.getFullYear(), pad(d.getMonth() + 1), pad(d.getDate()), pad(d.getHours()), pad(d.getMinutes()));
}

function shortVersion(raw) {
	const line = (raw || '').split('\n')[0].trim();
	if (!line)
		return _('Not found');
	const m = line.match(/v?\d+\.\d+\.\d+\S*/i);
	return m ? m[0] : line;
}

function rpcError(res, fallback) {
	return [ res?.message ? _(res.message) : fallback, res?.detail ].filter(Boolean).join('\n');
}

function parseIp4Cidr(s) {
	const m = s.match(/^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(?:\/([0-9]{1,2}))?$/);
	if (!m)
		return null;
	for (let i = 1; i <= 4; i++)
		if (+m[i] > 255) return null;
	if (m[5] != null && +m[5] > 32)
		return null;
	return m[5] != null ? s : s + '/32';
}

function parseIp6Cidr(s) {
	if (!s.includes(':'))
		return null;
	const parts = s.split('/');
	if (parts.length > 2)
		return null;
	const [ addr, pref ] = parts;
	if (pref != null && (!/^[0-9]{1,3}$/.test(pref) || +pref > 128))
		return null;
	if (!/^[0-9a-fA-F:]+$/.test(addr) || addr.includes(':::'))
		return null;
	const halves = addr.split('::');
	if (halves.length > 2)
		return null;
	let groups = 0;
	for (const h of halves) {
		if (!h) continue;
		for (const g of h.split(':')) {
			if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
			groups++;
		}
	}
	if ((halves.length === 1 && groups !== 8) || (halves.length === 2 && groups >= 8))
		return null;
	return (pref != null ? addr + '/' + pref : addr + '/128').toLowerCase();
}

function parseDomainList(text) {
	const map = new Map();
	const lines = String(text || '').split(/\r?\n/);
	for (let i = 0; i < lines.length; i++) {
		const body = lines[i].replace(/[ \t]*#.*$/, '');
		const clean = body.trim();
		if (!clean)
			continue;
		if (clean !== body)
			return { error: _('Invalid entry at line %d: %s').format(i + 1, body) };
		const v4 = parseIp4Cidr(clean);
		if (v4) {
			if (!map.has('4:' + v4)) map.set('4:' + v4, i + 1);
			continue;
		}
		const v6 = parseIp6Cidr(clean);
		if (v6) {
			if (!map.has('6:' + v6)) map.set('6:' + v6, i + 1);
			continue;
		}
		if (/^([0-9]+\.){3}[0-9]+(\/[0-9]+)?$/.test(clean) || clean.includes(':'))
			return { error: _('Invalid entry at line %d: %s').format(i + 1, clean) };

		const d = clean.toLowerCase().replace(/^(\*\.|\.)+/, '').replace(/\.+$/, '');
		const labels = d.split('.');
		if (!d || d.length > 253 || labels.length < 2 ||
		    !/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(labels[labels.length - 1]) ||
		    !labels.every(l => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l)))
			return { error: _('Invalid entry at line %d: %s').format(i + 1, clean) };
		if (!map.has('d:' + d))
			map.set('d:' + d, i + 1);
	}
	return { map };
}

function filterRouterHosts(hosts, devices) {
	const local = new Set();
	for (const d of Object.values(devices || {})) {
		if (d?.mac) local.add(d.mac.toUpperCase());
		for (const a of [ ...(d?.ipaddrs || []), ...(d?.ip6addrs || []) ])
			if (a?.address) local.add(a.address.toLowerCase());
	}
	return Object.fromEntries(Object.entries(hosts || {}).flatMap(([ mac, info ]) => {
		if (local.has(mac.toUpperCase())) return [];
		const ipaddrs = (info?.ipaddrs || []).filter(ip => !local.has(ip.toLowerCase()));
		const ip6addrs = (info?.ip6addrs || []).filter(ip => !local.has(ip.toLowerCase()));
		if ((info?.ipaddrs?.length || info?.ip6addrs?.length) && !ipaddrs.length && !ip6addrs.length) return [];
		return [[ mac, Object.assign({}, info, { ipaddrs, ip6addrs }) ]];
	}));
}

return view.extend({
	load() {
		return Promise.all([
			L.resolveDefault(getStatus(), null),
			L.resolveDefault(getVersion(), null),
			uci.load('singgate'),
			L.resolveDefault(getHostHints(), {}),
			L.resolveDefault(getNetworkDevices(), {}),
			L.resolveDefault(dumpInterfaces(), []),
			L.resolveDefault(readDomains(), null)
		]);
	},

	render([ statusRes, verRes, , rawHosts, devices, ifaces, domainsRes ]) {
		const hosts = filterRouterHosts(rawHosts, devices);
		const barStateEl = E('div', { 'class': 'v' }, '—');
		const barPanelEl = E('div', { 'class': 'v' }, '—');
		const barCnEl = E('div', { 'class': 'v' }, '—');
		const barVerEl = E('div', { 'class': 'v' }, verRes?.ok ? shortVersion(verRes.version) : _('Unknown'));
		let cnStateText = '—';
		let cnStateEl = null;
		let cnUpdateBtn = null;
		let cnUpdating = false;
		const setCnState = text => {
			cnStateText = text;
			if (cnStateEl)
				dom.content(cnStateEl, text);
		};

		const statusItem = (label, valEl) => E('div', {}, [
			E('div', { 'class': 'k' }, label),
			valEl
		]);

		const renderStatus = (st) => {
			if (st == null) {
				dom.content(barStateEl, [
					E('span', { 'class': 'singgate-dot muted' }),
					E('span', { 'class': 'singgate-text muted' }, _('Unknown'))
				]);
				dom.content(barPanelEl, '—');
				dom.content(barCnEl, '—');
				setCnState('—');
				return;
			}
			const cls = st.running ? 'success' : 'danger';
			const text = st.running ? _('Running') : _('Stopped');
			dom.content(barStateEl, [
				E('span', { 'class': 'singgate-dot ' + cls }),
				E('span', { 'class': 'singgate-text ' + cls }, text)
			]);
			dom.content(barPanelEl, E('span', {
				'class': 'singgate-text ' + (st.panel_enabled ? 'success' : 'muted')
			}, st.panel_enabled ? _('Enabled') : _('Disabled')));
			const cnTime = st.cn_cached && st.cn_mtime ? formatMtime(st.cn_mtime) : '';
			const bundledLabel = st.cn_bundled_date
				? '%s · %s'.format(_('Bundled'), st.cn_bundled_date)
				: _('Bundled snapshot');
			dom.content(barCnEl, cnTime ? '%s · %s'.format(_('Cached'), cnTime.slice(5)) : bundledLabel);
			setCnState(cnTime ? '%s · %s'.format(_('Cached'), cnTime) : bundledLabel);
		};

		const syncStatus = () => L.resolveDefault(getStatus(), null).then(st => renderStatus(st?.ok ? st : null));

		renderStatus(statusRes?.ok ? statusRes : null);

		const createUpdateCnWidget = () => {
			cnUpdateBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-action',
				'disabled': cnUpdating ? '' : null,
				'click': ui.createHandlerFn(this, async () => {
					cnUpdating = true;
					try {
						const res = await updateCn();
						if (!res?.ok)
							throw new Error(rpcError(res, _('Unable to update mainland China IP list.')));
						await syncStatus();
						ui.addNotification(null, E('p', res.unchanged
							? _('Mainland China IP list is already up to date.')
							: _('Mainland China IP list updated. Restart SingGate to apply.')), 'info')
							.scrollIntoView({ block: 'nearest' });
					}
					catch (e) {
						ui.addNotification(null, E('p', e.message), 'danger')
							.scrollIntoView({ block: 'nearest' });
					}
					finally {
						cnUpdating = false;
						if (cnUpdateBtn)
							cnUpdateBtn.disabled = false;
					}
				})
			}, _('Update list'));
			cnStateEl = E('span', {}, cnStateText);
			return E('div', { 'style': 'display:flex; align-items:center; gap:.75em; flex-wrap:wrap' }, [ cnUpdateBtn, cnStateEl ]);
		};

		const m = new form.Map('singgate', 'SingGate', 'minimal LuCI app for sing-box');
		const statusSection = E('div', { 'class': 'cbi-section' }, [
			E('style', [ STATUS_CSS ]),
			E('div', { 'class': 'cbi-section-node' }, [
				E('div', { 'class': 'singgate-status-bar' }, [
					statusItem(_('Running status'), barStateEl),
					statusItem(_('Panel'), barPanelEl),
					statusItem(_('Mainland China IP'), barCnEl),
					statusItem(_('sing-box version'), barVerEl)
				])
			])
		]);
		const bar = m.section(form.NamedSection, '_status');
		bar.anonymous = true;
		bar.render = () => statusSection;

		const s = m.section(form.NamedSection, 'config', 'singgate');
		s.tab('general', _('Basic settings'));
		s.tab('access', _('Access control'));
		s.tab('domains', _('Domain rules'));

		let o;
		o = s.taboption('general', form.ListValue, 'active_node', _('Active node'),
			_('Select a proxy node to enable SingGate, or choose Disabled to stop the service.'));
		o.value('disabled', _('Disabled'));
		for (const sec of uci.sections('singgate', 'node')) {
			const proto = (sec.type || '').toUpperCase();
			o.value(sec['.name'], proto ? '%s (%s)'.format(sec.label || sec['.name'], proto) : (sec.label || sec['.name']));
		}
		o.default = 'disabled';
		o.rmempty = false;

		o = s.taboption('general', form.ListValue, 'inbound_mode', _('Inbound mode'),
			_('Select transparent proxy inbound mode.'));
		o.value('tproxy', 'TProxy');
		o.value('tun', 'TUN');
		o.default = 'tproxy';
		o.rmempty = false;

		const parsePortSpec = p => {
			const m = String(p || '').trim().match(/^(\d+)(?:-(\d+))?$/);
			if (!m) return null;
			const a = +m[1], b = m[2] != null ? +m[2] : a;
			if (a < 1 || b < 1 || a > 65535 || b > 65535 || a > b) return null;
			return a === b ? String(a) : `${a}-${b}`;
		};
		o = s.taboption('general', form.Value, 'ports', _('Routing ports'),
			_('Specify ports or ranges (e.g. 1-65535) to proxy, separated by commas.'));
		o.rmempty = false;
		o.validate = (section_id, value) => {
			if (!section_id) return true;
			const parts = String(value || '').split(',');
			return parts.length && parts.every(parsePortSpec)
				? true : _('Enter ports or ranges (1-65535) separated by ASCII commas (,).');
		};
		o.write = (section_id, value) => {
			const ports = [ ...new Set(String(value || '').split(',').map(parsePortSpec).filter(Boolean)) ];
			uci.set('singgate', section_id, 'ports', ports.join(', '));
		};

		o = s.taboption('general', form.Flag, 'panel_enabled', _('Dashboard'),
			_('Dashboard assets are downloaded automatically on first use.'));
		o.rmempty = false;

		o = s.taboption('general', form.Value, 'panel_port', _('Listen port'));
		o.datatype = 'port';
		o.placeholder = '9091';
		o.rmempty = false;
		o.retain = true;
		o.depends('panel_enabled', '1');

		o = s.taboption('general', form.Value, 'panel_secret', _('Access secret'),
			_('Used to authenticate panel API access. It is recommended to set a custom secret instead of the default.'));
		o.password = true;
		o.retain = true;
		o.depends('panel_enabled', '1');

		o = s.taboption('general', form.Button, '_open_panel', _('Web UI'));
		o.inputstyle = 'action';
		o.inputtitle = _('Open', 'Dashboard');
		o.depends('panel_enabled', '1');
		o.onclick = function(ev, section_id) {
			const port = (this.section.formvalue(section_id, 'panel_port') || '9091').trim();
			window.open('http://' + location.hostname + ':' + port + '/dashboard/');
		};

		o = s.taboption('general', form.Flag, 'ipv6_support', _('IPv6 support'),
			_('Flexibly handle IPv6 traffic together with your configuration.'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('general', form.Flag, 'quic_reject', _('Reject QUIC'),
			_('Rejects proxied QUIC (UDP 80/443) so applications fall back to TCP immediately. Direct traffic is unaffected.'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('general', form.DummyValue, '_update_cn', _('Mainland China IP'),
			_('Updates are saved to cache and take effect the next time SingGate starts.'));
		o.cfgvalue = createUpdateCnWidget;

		o = s.taboption('access', form.MultiValue, 'listen_interfaces', _('Listen interfaces'),
			_('Select LAN/VLAN interfaces to proxy.'));
		const seenDevs = new Set();
		for (const iface of ifaces || []) {
			const dev = iface?.l3_device || iface?.device;
			const name = iface?.interface || '';
			if (!dev || seenDevs.has(dev) || dev === 'lo' || dev === 'singgate0' || dev === 'mimogate0' ||
			    name === 'loopback' || /^wan/i.test(name) ||
			    (iface?.route || []).some(r => r?.mask === 0))
				continue;
			seenDevs.add(dev);
			const label = name ? '%s (%s)'.format(dev, name) : dev;
			if (name === 'lan')
				o.default = dev;
			o.value(dev, label);
		}
		o.optional = false;
		o.rmempty = false;

		o = s.taboption('access', form.ListValue, 'acl_mode', _('Control mode'),
			_('Control which LAN devices use sing-box by MAC, IPv4, IPv6, or CIDR.'));
		o.value('all', _('All LAN devices'));
		o.value('bypass', _('Bypass listed devices'));
		o.value('proxy', _('Proxy listed devices only'));
		o.default = 'all';
		o.rmempty = false;

		o = fwtool.addMACOption(s, 'access', 'acl_mac', _('MAC addresses'), null, hosts || {});
		o.modalonly = false;
		o.retain = true;
		o.depends('acl_mode', /^(bypass|proxy)$/);

		o = fwtool.addIPOption(s, 'access', 'acl_ipv4', _('IPv4 addresses'), null, 'ipv4', hosts || {}, true);
		o.datatype = 'or(ip4addr, cidr4)';
		o.modalonly = false;
		o.retain = true;
		o.depends('acl_mode', /^(bypass|proxy)$/);

		o = fwtool.addIPOption(s, 'access', 'acl_ipv6', _('IPv6 addresses'), null, 'ipv6', hosts || {}, true);
		o.datatype = 'or(ip6addr, cidr6)';
		o.modalonly = false;
		o.retain = true;
		o.depends({ 'acl_mode': /^(bypass|proxy)$/, 'ipv6_support': '1' });

		o = fwtool.addMACOption(s, 'access', 'global_clients', _('Global proxy clients'), _('Skip mainland bypass rules and force all public TCP/UDP traffic via proxy for listed devices (MAC, IPv4, IPv6, or CIDR). Leave empty to disable.'), hosts || {});
		o.datatype = 'or(macaddr, ip4addr, cidr4, ip6addr, cidr6)';
		o.modalonly = false;
		o.optional = true;
		o.placeholder = _('-- add MAC or IP --');

		const domainsLoaded = !!domainsRes?.ok;
		const domainFiles = {
			direct: domainsLoaded ? domainsRes.direct : '',
			proxy: domainsLoaded ? domainsRes.proxy : ''
		};
		const domainLoadErr = domainsLoaded ? '' : rpcError(domainsRes, _('Unable to load domain rules.'));
		const normDomainText = s => {
			s = String(s || '').replace(/\r\n/g, '\n');
			return (s && !s.endsWith('\n')) ? s + '\n' : s;
		};
		let nextDirect = domainFiles.direct;
		let nextProxy = domainFiles.proxy;
		let domainsSaved = false;

		const validateDomains = (otherId, otherLabel) => function(section_id, value) {
			if (!section_id || !domainsLoaded)
				return true;
			const parsed = parseDomainList(value);
			if (parsed.error)
				return parsed.error;
			const other = parseDomainList(this.section.formvalue(section_id, otherId));
			if (!other.error) {
				for (const [ key, lineNo ] of parsed.map) {
					if (other.map.has(key))
						return _('Conflict with %s at line %d: %s').format(otherLabel, lineNo, key.slice(2));
				}
			}
			return true;
		};

		const addDomainOption = (name, title, desc, otherId, otherLabel, key) => {
			const fullDesc = domainLoadErr ? '%s %s'.format(desc, domainLoadErr) : desc;
			const opt = s.taboption('domains', form.TextValue, name, title, fullDesc);
			opt.rows = 10;
			opt.monospace = true;
			opt.optional = true;
			opt.rmempty = false;
			opt.readonly = !domainsLoaded;
			opt.cfgvalue = () => domainFiles[key];
			opt.validate = validateDomains(otherId, otherLabel);
			opt.write = (section_id, value) => {
				if (!domainsLoaded)
					return;
				const val = value || '';
				if (key === 'direct') nextDirect = val;
				else nextProxy = val;
			};
			opt.remove = (section_id) => opt.write(section_id, '');
		};

		addDomainOption('_direct_domains', _('Direct domains'),
			_('Matched by domain suffix (includes subdomains) or IP/CIDR and forced direct before proxy rules. Saved to /etc/singgate/direct.txt; one entry per line, # comments supported.'),
			'_proxy_domains', _('Proxy domains'), 'direct');

		const proxyDesc = [
			_('Matched by domain suffix (includes subdomains) or IP/CIDR and forced via proxy before the mainland China list. Saved to /etc/singgate/proxy.txt; one entry per line, # comments supported.')
		];
		if (domainsRes?.ok && !domainsRes.nftset)
			proxyDesc.push(_('Note: lite dnsmasq detected; install dnsmasq-full to force-proxy domains resolving to mainland China IPs.'));

		addDomainOption('_proxy_domains', _('Proxy domains'),
			proxyDesc.join(' '),
			'_direct_domains', _('Direct domains'), 'proxy');

		this.handleSave = (ev) => {
			if (s.formvalue('config', 'acl_mode') === 'bypass') {
				const arr = (f) => { const v = s.formvalue('config', f); return Array.isArray(v) ? v : v ? [v] : []; };
				const norm = (v) => { const t = String(v || '').trim(); return parseIp4Cidr(t) || parseIp6Cidr(t) || t.toLowerCase(); };
				const blocked = new Set([ ...arr('acl_mac'), ...arr('acl_ipv4'), ...arr('acl_ipv6') ].map(norm).filter(Boolean));
				const conflict = arr('global_clients').find((v) => blocked.has(norm(v)));
				if (conflict)
					return Promise.reject(new Error(_('Conflicts with bypass list: %s').format(conflict)));
			}
			nextDirect = domainFiles.direct;
			nextProxy = domainFiles.proxy;
			return m.save(async () => {
				const activeNode = uci.get('singgate', 'config', 'active_node') || 'disabled';
				if (activeNode && activeNode !== 'disabled') {
					const nodeSec = uci.get('singgate', activeNode);
					if (!nodeSec || nodeSec['.type'] !== 'node')
						throw new Error(_('Selected active node does not exist.'));
					const payload = JSON.stringify({
						inbound_mode: uci.get('singgate', 'config', 'inbound_mode') || 'tproxy',
						ipv6_support: uci.get('singgate', 'config', 'ipv6_support') ?? '1',
						panel_enabled: uci.get('singgate', 'config', 'panel_enabled') || '0',
						panel_port: uci.get('singgate', 'config', 'panel_port') || '9091',
						panel_secret: uci.get('singgate', 'config', 'panel_secret') || '',
						node: nodeSec
					});
					const chk = await checkNodes(payload);
					if (!chk?.ok)
						throw new Error(rpcError(chk, _('Configuration validation failed.')));
				}

				if (!domainsLoaded)
					return;
				const dNorm = normDomainText(nextDirect);
				const pNorm = normDomainText(nextProxy);
				if (dNorm === normDomainText(domainFiles.direct) && pNorm === normDomainText(domainFiles.proxy))
					return;
				const res = await saveDomains(dNorm, pNorm);
				if (!res?.ok)
					throw new Error(rpcError(res, _('Unable to save domain rules.')));
				domainFiles.direct = dNorm;
				domainFiles.proxy = pNorm;
				domainsSaved = true;
			});
		};

		this.handleSaveApply = async (ev, mode) => {
			domainsSaved = false;
			await this.handleSave(ev);
			const changes = await uci.changes();
			if (Object.keys(changes || {}).length) {
				ui.changes.apply(mode == '0');
				return;
			}
			if (domainsSaved) {
				const st = await L.resolveDefault(getStatus(), null);
				const action = (st?.running || st?.pid) ? 'restart'
					: (st?.enabled && st?.configured) ? 'start' : null;
				if (action) {
					const act = await serviceAction(action);
					if (!act?.ok)
						throw new Error(rpcError(act, _('Service action failed.')));
					await syncStatus();
				}
				ui.addNotification(null, E('p', _('Configuration changes applied.')), 'info');
				return;
			}
			ui.changes.apply(mode == '0');
		};

		poll.add(() => document.hidden ? Promise.resolve() : syncStatus(), POLL_INTERVAL);

		return m.render();
	}
});
