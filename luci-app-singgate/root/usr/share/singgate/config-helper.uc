#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';

const DEFAULT_PORTS_FILE = '/usr/share/singgate/proxy-ports.default';
const CN_CACHE = '/etc/singgate/cn.nft';
const CN_DEFAULT = '/usr/share/singgate/cn.nft';
const DEFAULT_DIRECT_LIST = '/etc/singgate/direct.txt';
const DEFAULT_PROXY_LIST = '/etc/singgate/proxy.txt';

function fail(msg) {
	warn(msg + '\n');
	exit(1);
}

// Strip JSONC comments (//, /* */, #) and trailing commas outside strings.
function stripJsonc(text) {
	text = replace(text, /^\xef\xbb\xbf/, '');
	const len = length(text);
	const out = [];
	let i = 0;
	let inStr = false;
	let escaped = false;
	let inLine = false;
	let inBlock = false;

	while (i < len) {
		const c = substr(text, i, 1);
		if (inLine) {
			if (c == '\n') {
				inLine = false;
				push(out, c);
			}
			i++;
			continue;
		}
		if (inBlock) {
			if (c == '*' && substr(text, i + 1, 1) == '/') {
				inBlock = false;
				i += 2;
			} else {
				i++;
			}
			continue;
		}
		if (inStr) {
			push(out, c);
			if (escaped)
				escaped = false;
			else if (c == '\\')
				escaped = true;
			else if (c == '"')
				inStr = false;
			i++;
			continue;
		}
		if (c == '"') {
			inStr = true;
			push(out, c);
			i++;
			continue;
		}
		if (c == '#' || (c == '/' && substr(text, i + 1, 1) == '/')) {
			inLine = true;
			i += (c == '#') ? 1 : 2;
			continue;
		}
		if (c == '/' && substr(text, i + 1, 1) == '*') {
			inBlock = true;
			i += 2;
			continue;
		}
		push(out, c);
		i++;
	}
	if (inBlock)
		fail('Unterminated block comment in JSON configuration.');

	// Remove trailing commas before } or ] outside strings.
	const cleaned = join('', out);
	const clen = length(cleaned);
	const res = [];
	inStr = false;
	escaped = false;
	for (let j = 0; j < clen; j++) {
		const c = substr(cleaned, j, 1);
		if (inStr) {
			push(res, c);
			if (escaped)
				escaped = false;
			else if (c == '\\')
				escaped = true;
			else if (c == '"')
				inStr = false;
			continue;
		}
		if (c == '"') {
			inStr = true;
			push(res, c);
			continue;
		}
		if (c == ',') {
			let k = j + 1;
			while (k < clen && match(substr(cleaned, k, 1), /^[ \t\r\n]$/))
				k++;
			const next = substr(cleaned, k, 1);
			if (next == '}' || next == ']')
				continue;
		}
		push(res, c);
	}
	return join('', res);
}

function loadConfig(path) {
	const raw = fs.readfile(path);
	if (raw == null)
		fail('Could not read configuration file: ' + path);
	let cfg;
	try {
		cfg = json(stripJsonc(raw));
	} catch (e) {
		fail('Invalid JSON configuration: ' + e);
	}
	if (type(cfg) != 'object')
		fail('Configuration root must be a JSON object.');
	return cfg;
}

function parseIp4Cidr(s) {
	if (type(s) != 'string')
		return null;
	const m = match(s, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(\/([0-9]{1,2}))?$/);
	if (!m)
		return null;
	for (let i = 1; i <= 4; i++) {
		if (int(m[i]) > 255)
			return null;
	}
	if (m[6] != null && int(m[6]) > 32)
		return null;
	return m[5] ? s : s + '/32';
}

function parseIp6Cidr(s) {
	if (type(s) != 'string' || index(s, ':') < 0)
		return null;
	const parts = split(s, '/');
	if (length(parts) > 2)
		return null;
	const addr = parts[0];
	const pref = parts[1];
	if (pref != null && (!match(pref, /^[0-9]{1,3}$/) || int(pref) > 128))
		return null;
	if (!match(addr, /^[0-9a-fA-F:]+$/) || index(addr, ':::') >= 0)
		return null;
	const halves = split(addr, '::');
	if (length(halves) > 2)
		return null;
	let groups = 0;
	for (let h in halves) {
		if (!length(h))
			continue;
		for (let g in split(h, ':')) {
			if (!match(g, /^[0-9a-fA-F]{1,4}$/))
				return null;
			groups++;
		}
	}
	if ((length(halves) == 1 && groups != 8) || (length(halves) == 2 && groups >= 8))
		return null;
	return lc(pref != null ? addr + '/' + pref : addr + '/128');
}

function validIpOrCidr4(s) {
	return parseIp4Cidr(s) != null;
}

function validIpOrCidr6(s) {
	return parseIp6Cidr(s) != null;
}

function splitTokens(val) {
	if (type(val) == 'array')
		val = join(' ', val);
	if (type(val) != 'string')
		return [];
	return filter(split(val, /[, \t\r\n]+/), item => item != '');
}

function unique(arr) {
	const seen = {};
	const out = [];
	for (let item in arr) {
		if (!seen[item]) {
			seen[item] = true;
			push(out, item);
		}
	}
	return out;
}

function inspectFields(cfg) {
	let proxyMode = 'tun';
	let tproxyPort = 0;
	let tproxyIpv6 = 1;
	let tunIpv6 = 0;
	let dnsPort = 0;

	if (type(cfg.inbounds) == 'array') {
		for (let ib in cfg.inbounds) {
			if (type(ib) != 'object')
				continue;
			if (ib.type == 'tun') {
				const addrs = type(ib.address) == 'array' ? ib.address : (type(ib.address) == 'string' ? [ ib.address ] : []);
				for (let a in addrs) {
					if (type(a) == 'string' && index(a, ':') >= 0)
						tunIpv6 = 1;
				}
				if (ib.inet6_address != null && ib.inet6_address != '')
					tunIpv6 = 1;
			}
			if (ib.type == 'tproxy' && type(ib.listen_port) == 'int') {
				proxyMode = 'tproxy';
				tproxyPort = ib.listen_port;
				if (type(ib.listen) == 'string' && match(ib.listen, /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/))
					tproxyIpv6 = 0;
			}
			if (ib.tag == 'dns-in' && type(ib.listen_port) == 'int')
				dnsPort = ib.listen_port;
		}
	}
	if (dnsPort < 1 || dnsPort > 65535)
		dnsPort = 0;

	return { proxyMode, tproxyPort, tproxyIpv6, tunIpv6, dnsPort };
}

function rejectFakeIp(cfg) {
	if (type(cfg.dns) != 'object')
		return;
	if (type(cfg.dns.fakeip) == 'object' && cfg.dns.fakeip.enabled !== false)
		fail('Fake-IP is not supported. Remove fakeip from your configuration and try again.');
	if (type(cfg.dns.servers) == 'array') {
		for (let srv in cfg.dns.servers) {
			if (type(srv) == 'object' && (srv.type == 'fakeip' || srv.address == 'fakeip'))
				fail('Fake-IP is not supported. Remove fakeip from your configuration and try again.');
		}
	}
}

function isPlaceholderHost(val) {
	if (type(val) != 'string')
		return true;
	const host = lc(trim(replace(val, /\]+$/, '')));
	return index([ '', '192.0.2.1', 'example.com' ], host) >= 0;
}

function hasValidPeers(peers) {
	if (type(peers) != 'array')
		return false;
	for (let p in peers) {
		if (type(p) != 'object')
			continue;
		const addr = p.address ?? p.server;
		if (type(addr) == 'string' && !isPlaceholderHost(addr))
			return true;
	}
	return false;
}

function rejectSkeletonNodes(cfg) {
	const allowedOutbounds = [ 'direct', 'block', 'dns' ];

	if (type(cfg.outbounds) == 'array') {
		for (let ob in cfg.outbounds) {
			if (type(ob) != 'object')
				continue;
			const t = type(ob.type) == 'string' ? lc(ob.type) : '';
			if (ob.tag == 'main-out' || index(allowedOutbounds, t) < 0)
				fail('Proxy nodes are managed on the Node management page. Remove proxy outbounds from the JSON configuration.');
		}
	}

	if (exists(cfg, 'log'))
		fail('Log settings are managed on the Status & logs page. Remove "log" from the JSON configuration.');

	if (type(cfg.inbounds) == 'array') {
		for (let ib in cfg.inbounds) {
			if (type(ib) != 'object')
				continue;
			const t = type(ib.type) == 'string' ? lc(ib.type) : '';
			if (t == 'tproxy' || t == 'tun')
				fail('TProxy and TUN inbounds are automatically generated by SingGate. Remove tproxy/tun inbounds from the JSON configuration.');
		}
	}

	if (type(cfg.experimental) == 'object' && exists(cfg.experimental, 'clash_api'))
		fail('Dashboard settings are managed on the Proxy settings page. Remove clash_api and api services from the JSON configuration.');

	if (type(cfg.experimental) == 'object' && exists(cfg.experimental, 'cache_file'))
		fail('experimental.cache_file is managed automatically by SingGate. Remove it from the JSON configuration.');

	if (type(cfg.services) == 'array') {
		for (let svc in cfg.services) {
			if (type(svc) != 'object')
				continue;
			const t = type(svc.type) == 'string' ? lc(svc.type) : '';
			if (t == 'api')
				fail('Dashboard settings are managed on the Proxy settings page. Remove clash_api and api services from the JSON configuration.');
		}
	}

	if (type(cfg.route) == 'object' && exists(cfg.route, 'default_mark'))
		fail('route.default_mark is managed automatically by SingGate. Remove it from the JSON configuration.');

	if (type(cfg.endpoints) == 'array') {
		for (let ep in cfg.endpoints) {
			if (type(ep) != 'object')
				continue;
			const t = type(ep.type) == 'string' ? lc(ep.type) : '';
			if (ep.tag == 'main-out' || !match(t, /-server$/))
				fail('Proxy nodes are managed on the Node management page. Remove proxy endpoints from the JSON configuration.');
		}
	}
}

function nonEmpty(v) {
	return type(v) == 'string' ? length(trim(v)) > 0 : (v != null && v != '');
}

function parseNodePort(val, label) {
	const p = int(val ?? 0);
	if (p < 1 || p > 65535)
		fail((label || 'Node') + ': server port must be between 1 and 65535.');
	return p;
}

function parsePortRange(tok, sep, forceRange) {
	const m = match(tok, /^([0-9]+)([:-]([0-9]+))?$/);
	if (!m) return null;
	const a = int(m[1]), b = (m[3] != null && m[3] != '') ? int(m[3]) : a;
	if (a < 1 || b < 1 || a > 65535 || b > 65535 || a > b) return null;
	return (forceRange || a != b) ? sprintf('%d%s%d', a, sep, b) : sprintf('%d', a);
}

function requireServer(val, label) {
	const s = trim('' + (val ?? ''));
	if (!length(s) || isPlaceholderHost(s))
		fail((label || 'Node') + ': server address is required.');
	return s;
}

function buildTls(node, required) {
	const t = lc('' + (node.type ?? ''));
	const sec = lc('' + (node.security ?? ''));
	const isReality = (t == 'vless' && sec == 'reality');
	const enabled = required || isReality || (sec == 'tls') || (sec == '' && node.tls == '1');
	if (!enabled)
		return null;

	const tls = { enabled: true };
	if (nonEmpty(node.tls_sni))
		tls.server_name = trim('' + node.tls_sni);
	if (node.tls_insecure == '1' && !isReality)
		tls.insecure = true;
	if (nonEmpty(node.tls_alpn) && !isReality) {
		const alpn = splitTokens(node.tls_alpn);
		if (length(alpn))
			tls.alpn = alpn;
	}
	if (isReality) {
		const pk = trim('' + (node.reality_public_key ?? ''));
		if (!length(pk))
			fail((node.label || 'VLESS') + ': Reality public key is required.');
		tls.reality = {
			enabled: true,
			public_key: pk
		};
		if (nonEmpty(node.reality_short_id))
			tls.reality.short_id = trim('' + node.reality_short_id);
		const fp = trim('' + (node.utls_fingerprint ?? '')) || 'chrome';
		tls.utls = { enabled: true, fingerprint: fp };
	} else if (node.utls_enabled == '1') {
		const fp = trim('' + (node.utls_fingerprint ?? '')) || 'chrome';
		tls.utls = { enabled: true, fingerprint: fp };
	}
	return tls;
}

function buildTransport(node) {
	const tr = lc(trim('' + (node.transport ?? '')));
	if (!length(tr) || tr == 'tcp')
		return null;
	if (tr == 'ws') {
		const out = { type: 'ws', path: nonEmpty(node.ws_path) ? trim('' + node.ws_path) : '/' };
		if (nonEmpty(node.ws_host))
			out.headers = { Host: trim('' + node.ws_host) };
		return out;
	}
	if (tr == 'grpc') {
		const out = { type: 'grpc' };
		if (nonEmpty(node.grpc_service_name))
			out.service_name = trim('' + node.grpc_service_name);
		return out;
	}
	if (tr == 'httpupgrade') {
		const out = { type: 'httpupgrade' };
		if (nonEmpty(node.httpupgrade_path))
			out.path = trim('' + node.httpupgrade_path);
		if (nonEmpty(node.httpupgrade_host))
			out.host = trim('' + node.httpupgrade_host);
		return out;
	}
	fail((node.label || 'Node') + ': unsupported transport "' + tr + '".');
}

function compileNode(node) {
	if (type(node) != 'object')
		fail('Invalid proxy node definition.');
	const label = nonEmpty(node.label) ? trim('' + node.label) : 'Node';
	const t = lc(trim('' + (node.type ?? '')));
	if (!length(t))
		fail(label + ': protocol type is required.');

	if (t == 'raw') {
		const rawText = '' + (node.raw_json ?? '');
		if (!length(trim(rawText)))
			fail(label + ': raw outbound JSON is required.');
		let obj;
		try {
			obj = json(stripJsonc(rawText));
		} catch (e) {
			fail(label + ': invalid raw JSON: ' + e);
		}
		if (type(obj) != 'object' || type(obj.type) != 'string' || !length(trim(obj.type)))
			fail(label + ': raw JSON must be an object with a valid "type" field.');
		const rt = lc(trim(obj.type));
		if (index([ 'direct', 'block', 'dns', 'selector', 'urltest' ], rt) >= 0 || match(rt, /-server$/))
			fail(label + ': raw JSON type "' + rt + '" cannot be used as a proxy node.');
		if (obj.server != null && isPlaceholderHost(obj.server))
			fail(label + ': replace placeholder server in raw JSON.');
		if (type(obj.peers) == 'array' && !hasValidPeers(obj.peers))
			fail(label + ': raw JSON peers must contain a valid server address.');
		obj.tag = 'main-out';
		return { kind: (rt == 'wireguard' || rt == 'tailscale') ? 'endpoint' : 'outbound', data: obj };
	}

	const server = requireServer(node.server, label);
	const server_port = parseNodePort(node.server_port, label);

	if (t == 'hysteria2') {
		if (!nonEmpty(node.password))
			fail(label + ': password is required.');
		const ob = {
			type: 'hysteria2',
			tag: 'main-out',
			server,
			server_port,
			password: '' + node.password,
			tls: buildTls(node, true)
		};
		if (nonEmpty(node.server_ports)) {
			const hops = map(splitTokens(node.server_ports), tok =>
				parsePortRange(tok, ':', true) || fail(label + ': invalid port hopping entry "' + tok + '".'));
			if (length(hops)) {
				ob.server_ports = unique(hops);
				if (nonEmpty(node.hop_interval))
					ob.hop_interval = trim('' + node.hop_interval);
			}
		}
		const up = int(node.up_mbps ?? 0);
		const down = int(node.down_mbps ?? 0);
		if (up > 0) ob.up_mbps = up;
		if (down > 0) ob.down_mbps = down;
		const bbrProfile = lc(trim('' + (node.bbr_profile ?? '')));
		if (index([ 'conservative', 'standard', 'aggressive' ], bbrProfile) >= 0)
			ob.bbr_profile = bbrProfile;
		if (node.obfs_type == 'salamander' && nonEmpty(node.obfs_password))
			ob.obfs = { type: 'salamander', password: '' + node.obfs_password };
		return { kind: 'outbound', data: ob };
	}

	const applyTcpDial = ob => {
		if (node.tcp_fast_open == '1')
			ob.tcp_fast_open = true;
		return ob;
	};

	if (t == 'vless') {
		const uuid = trim('' + (node.uuid ?? ''));
		if (!length(uuid))
			fail(label + ': UUID is required.');
		const ob = { type: 'vless', tag: 'main-out', server, server_port, uuid };
		if (nonEmpty(node.flow))
			ob.flow = trim('' + node.flow);
		if (nonEmpty(node.packet_encoding))
			ob.packet_encoding = trim('' + node.packet_encoding);
		const tr = buildTransport(node);
		if (tr) ob.transport = tr;
		const tls = buildTls(node, false);
		if (tls) ob.tls = tls;
		return { kind: 'outbound', data: applyTcpDial(ob) };
	}

	if (t == 'trojan') {
		if (!nonEmpty(node.password))
			fail(label + ': password is required.');
		const ob = { type: 'trojan', tag: 'main-out', server, server_port, password: '' + node.password };
		const tr = buildTransport(node);
		if (tr) ob.transport = tr;
		const tls = buildTls(node, node.security != 'none');
		if (tls) ob.tls = tls;
		return { kind: 'outbound', data: applyTcpDial(ob) };
	}

	if (t == 'shadowsocks') {
		const method = trim('' + (node.method ?? ''));
		if (!length(method))
			fail(label + ': encryption method is required.');
		if (!nonEmpty(node.password))
			fail(label + ': password is required.');
		return {
			kind: 'outbound',
			data: applyTcpDial({ type: 'shadowsocks', tag: 'main-out', server, server_port, method, password: '' + node.password })
		};
	}

	if (t == 'tuic') {
		const uuid = trim('' + (node.uuid ?? ''));
		if (!length(uuid))
			fail(label + ': UUID is required.');
		const ob = {
			type: 'tuic',
			tag: 'main-out',
			server,
			server_port,
			uuid,
			tls: buildTls(node, true)
		};
		if (nonEmpty(node.password))
			ob.password = '' + node.password;
		if (nonEmpty(node.congestion_control))
			ob.congestion_control = trim('' + node.congestion_control);
		if (nonEmpty(node.udp_relay_mode))
			ob.udp_relay_mode = trim('' + node.udp_relay_mode);
		if (node.zero_rtt_handshake == '1')
			ob.zero_rtt_handshake = true;
		return { kind: 'outbound', data: ob };
	}

	if (t == 'anytls') {
		if (!nonEmpty(node.password))
			fail(label + ': password is required.');
		const ob = {
			type: 'anytls',
			tag: 'main-out',
			server,
			server_port,
			password: '' + node.password,
			tls: buildTls(node, true)
		};
		if (nonEmpty(node.idle_session_check_interval))
			ob.idle_session_check_interval = trim('' + node.idle_session_check_interval);
		if (nonEmpty(node.idle_session_timeout))
			ob.idle_session_timeout = trim('' + node.idle_session_timeout);
		const minIdle = int(node.min_idle_session ?? 0);
		if (minIdle > 0)
			ob.min_idle_session = minIdle;
		return { kind: 'outbound', data: applyTcpDial(ob) };
	}

	if (t == 'socks') {
		const ob = { type: 'socks', tag: 'main-out', server, server_port };
		if (nonEmpty(node.socks_version))
			ob.version = trim('' + node.socks_version);
		if (nonEmpty(node.username))
			ob.username = '' + node.username;
		if (nonEmpty(node.password))
			ob.password = '' + node.password;
		return { kind: 'outbound', data: applyTcpDial(ob) };
	}

	if (t == 'http') {
		const ob = { type: 'http', tag: 'main-out', server, server_port };
		if (nonEmpty(node.username))
			ob.username = '' + node.username;
		if (nonEmpty(node.password))
			ob.password = '' + node.password;
		const tls = buildTls(node, false);
		if (tls) ob.tls = tls;
		return { kind: 'outbound', data: applyTcpDial(ob) };
	}

	fail(label + ': unsupported protocol "' + t + '".');
}

function loadRuleFile(path) {
	const raw = fs.readfile(path);
	if (raw == null)
		return { domains: [], ip4: [], ip6: [] };
	const seen = {};
	const domains = [];
	const ip4 = [];
	const ip6 = [];
	const lines = split(raw, /\r?\n/);
	for (let idx = 0; idx < length(lines); idx++) {
		const body = replace(lines[idx], /[ \t]*#.*$/, '');
		const clean = trim(body);
		if (!length(clean))
			continue;
		if (clean != body)
			fail(sprintf('Invalid entry in %s line %d: %s', path, idx + 1, body));
		const v4 = parseIp4Cidr(clean);
		if (v4 != null) {
			if (!seen['4:' + v4]) { seen['4:' + v4] = true; push(ip4, v4); }
			continue;
		}
		const v6 = parseIp6Cidr(clean);
		if (v6 != null) {
			if (!seen['6:' + v6]) { seen['6:' + v6] = true; push(ip6, v6); }
			continue;
		}
		if (match(clean, /^([0-9]+\.){3}[0-9]+(\/[0-9]+)?$/) || index(clean, ':') >= 0)
			fail(sprintf('Invalid entry in %s line %d: %s', path, idx + 1, clean));

		let d = lc(clean);
		d = replace(d, /^(\*\.|\.)+/, '');
		d = replace(d, /\.+$/, '');
		const labels = split(d, '.');
		if (!length(d) || length(d) > 253 || length(labels) < 2 ||
		    !match(labels[length(labels) - 1], /^([a-z]{2,63}|xn--[a-z0-9-]{1,59})$/))
			fail(sprintf('Invalid entry in %s line %d: %s', path, idx + 1, clean));
		for (let label in labels) {
			if (!match(label, /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/))
				fail(sprintf('Invalid entry in %s line %d: %s', path, idx + 1, clean));
		}
		if (!seen['d:' + d]) {
			seen['d:' + d] = true;
			push(domains, d);
		}
	}
	return { domains, ip4, ip6 };
}

function loadRuleLists(directPath, proxyPath) {
	const direct = loadRuleFile(directPath || getenv('DIRECT_LIST') || DEFAULT_DIRECT_LIST);
	const proxy = loadRuleFile(proxyPath || getenv('PROXY_LIST') || DEFAULT_PROXY_LIST);
	for (let key in [ 'domains', 'ip4', 'ip6' ]) {
		if (!length(direct[key]) || !length(proxy[key]))
			continue;
		const map = {};
		for (let item in direct[key])
			map[item] = true;
		for (let item in proxy[key]) {
			if (map[item])
				fail('Entry appears in both direct.txt and proxy.txt: ' + item);
		}
	}
	return { direct, proxy };
}

function cmdDnsmasqDomains() {
	const lists = loadRuleLists();
	for (let dom in lists.direct.domains)
		print('force_direct_dyn ' + dom + '\n');
	for (let dom in lists.proxy.domains)
		print('force_proxy_dyn ' + dom + '\n');
}

function cmdValidateDomains(directPath, proxyPath) {
	loadRuleLists(directPath, proxyPath);
}

function parseClientSets(uci, opts) {
	const macs = [];
	const ip4s = [];
	const ip6s = [];
	for (let opt in opts) {
		for (let raw in splitTokens(uci.get('singgate', 'config', opt))) {
			const item = lc(raw);
			const v4 = parseIp4Cidr(item);
			const v6 = v4 == null ? parseIp6Cidr(item) : null;
			if (match(item, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/))
				push(macs, item);
			else if (v4 != null)
				push(ip4s, v4);
			else if (v6 != null)
				push(ip6s, v6);
		}
	}
	return { macs: unique(macs), ip4s: unique(ip4s), ip6s: unique(ip6s) };
}

function hasLegacyDnsRules(rules) {
	if (type(rules) != 'array')
		return false;
	for (let r in rules) {
		if (type(r) != 'object')
			continue;
		if (exists(r, 'strategy') || exists(r, 'rule_set_ip_cidr_accept_empty') ||
		    (!r.match_response && (exists(r, 'ip_cidr') || exists(r, 'ip_is_private') || exists(r, 'ip_accept_any'))) ||
		    (type(r.rules) == 'array' && hasLegacyDnsRules(r.rules)))
			return true;
	}
	return false;
}

function injectDomains(cfg, uci, ipv6Support) {
	const lists = loadRuleLists();
	const directDomains = lists.direct.domains;
	const proxyDomains = lists.proxy.domains;
	const directCidrs = [ ...lists.direct.ip4, ...lists.direct.ip6 ];
	const proxyCidrs = [ ...lists.proxy.ip4, ...lists.proxy.ip6 ];
	const gcl = parseClientSets(uci, [ 'global_clients' ]);
	const gMacs = gcl.macs;
	const gCidrs = [ ...gcl.ip4s, ...gcl.ip6s ];
	const hasGlobal = length(gMacs) > 0 || length(gCidrs) > 0;
	const hasRules = length(directDomains) > 0 || length(proxyDomains) > 0 ||
		length(directCidrs) > 0 || length(proxyCidrs) > 0 || hasGlobal;
	if (!hasRules && ipv6Support)
		return;

	let directOut = null;
	let firstProxyOut = null;
	const nonProxyTags = {};
	if (type(cfg.outbounds) == 'array') {
		for (let ob in cfg.outbounds) {
			if (type(ob) != 'object' || type(ob.type) != 'string' || type(ob.tag) != 'string' || !length(ob.tag))
				continue;
			const t = lc(ob.type);
			if (t == 'direct') {
				if (!directOut) directOut = ob.tag;
				nonProxyTags[ob.tag] = true;
			} else if (t == 'block' || t == 'dns') {
				nonProxyTags[ob.tag] = true;
			} else if (!firstProxyOut) {
				firstProxyOut = ob.tag;
			}
		}
	}

	if (hasRules) {
		if (!firstProxyOut && type(cfg.endpoints) == 'array') {
			for (let ep in cfg.endpoints) {
				if (type(ep) == 'object' && type(ep.type) == 'string' && !match(lc(ep.type), /-server$/) && type(ep.tag) == 'string' && length(ep.tag)) {
					firstProxyOut = ep.tag;
					break;
				}
			}
		}
		const finalTag = (type(cfg.route.final) == 'string' && length(cfg.route.final) && !nonProxyTags[cfg.route.final])
			? cfg.route.final : null;
		const proxyOut = finalTag || firstProxyOut;

		if ((length(directDomains) || length(directCidrs)) && !directOut)
			fail('Direct domain rules require a direct outbound in configuration.');
		if ((length(proxyDomains) || length(proxyCidrs) || hasGlobal) && !proxyOut)
			fail('Proxy domain rules require a proxy outbound in configuration.');

		const rules = type(cfg.route.rules) == 'array' ? cfg.route.rules : [];
		let idx = 0;
		while (idx < length(rules)) {
			const r = rules[idx];
			if (type(r) != 'object' || !(r.action == 'hijack-dns' || r.action == 'sniff' || r.action == 'resolve' || r.ip_is_private === true))
				break;
			idx++;
		}
		const nextRules = [];
		for (let i = 0; i < idx; i++)
			push(nextRules, rules[i]);
		if (length(gMacs))
			push(nextRules, { source_mac_address: gMacs, action: 'route', outbound: proxyOut });
		if (length(gCidrs))
			push(nextRules, { source_ip_cidr: gCidrs, action: 'route', outbound: proxyOut });
		if (length(directDomains))
			push(nextRules, { domain_suffix: directDomains, action: 'route', outbound: directOut });
		if (length(directCidrs))
			push(nextRules, { ip_cidr: directCidrs, action: 'route', outbound: directOut });
		if (length(proxyDomains))
			push(nextRules, { domain_suffix: proxyDomains, action: 'route', outbound: proxyOut });
		if (length(proxyCidrs))
			push(nextRules, { ip_cidr: proxyCidrs, action: 'route', outbound: proxyOut });
		for (let i = idx; i < length(rules); i++)
			push(nextRules, rules[i]);
		cfg.route.rules = nextRules;
	}

	const defRes = type(cfg.route.default_domain_resolver) == 'string'
		? cfg.route.default_domain_resolver
		: cfg.route.default_domain_resolver?.server;
	let directDns = null;
	let proxyDns = null;
	const proxyDnsTags = {};
	if (type(cfg.dns) == 'object' && type(cfg.dns.servers) == 'array') {
		for (let s in cfg.dns.servers) {
			if (type(s) != 'object' || type(s.tag) != 'string' || !length(s.tag))
				continue;
			if (type(s.detour) == 'string' && length(s.detour) && !nonProxyTags[s.detour]) {
				if (!proxyDns) proxyDns = s.tag;
				proxyDnsTags[s.tag] = true;
			} else if (s.type != 'fakeip') {
				if (!directDns || s.tag == defRes) directDns = s.tag;
			}
		}
		if (length(directDomains) || length(proxyDomains)) {
			const dnsAdded = [];
			if (length(directDomains) && directDns)
				push(dnsAdded, { domain_suffix: directDomains, action: 'route', server: directDns });
			if (length(proxyDomains) && proxyDns)
				push(dnsAdded, { domain_suffix: proxyDomains, action: 'route', server: proxyDns });
			if (length(dnsAdded)) {
				if (type(cfg.dns.rules) == 'array') {
					for (let r in cfg.dns.rules)
						push(dnsAdded, r);
				}
				cfg.dns.rules = dnsAdded;
			}
		}
	}

	if (ipv6Support)
		return;

	if (type(cfg.route.default_domain_resolver) == 'string' && length(cfg.route.default_domain_resolver))
		cfg.route.default_domain_resolver = { server: cfg.route.default_domain_resolver, strategy: 'ipv4_only' };
	else if (type(cfg.route.default_domain_resolver) == 'object' && !nonEmpty(cfg.route.default_domain_resolver.strategy))
		cfg.route.default_domain_resolver.strategy = 'ipv4_only';

	if (type(cfg.dns) != 'object')
		return;
	const dnsRules = type(cfg.dns.rules) == 'array' ? cfg.dns.rules : [];
	if (hasLegacyDnsRules(dnsRules)) {
		if (!nonEmpty(cfg.dns.strategy))
			cfg.dns.strategy = 'ipv4_only';
		return;
	}
	const aaaaEmpty = { query_type: [ 'AAAA' ], action: 'predefined', rcode: 'NOERROR' };
	const nextDns = [];
	let insertedGlobal = false;
	for (let r in dnsRules) {
		if (type(r) != 'object') {
			push(nextDns, r);
			continue;
		}
		const act = r.action || 'route';
		const isProxyRoute = (act == 'route' && type(r.server) == 'string' && proxyDnsTags[r.server]);
		if (!insertedGlobal && isProxyRoute && type(r.domain_suffix) == 'array' && length(r.domain_suffix)) {
			push(nextDns, { domain_suffix: r.domain_suffix, query_type: [ 'AAAA' ], action: 'predefined', rcode: 'NOERROR' }, r);
			continue;
		}
		if (!insertedGlobal && (act == 'evaluate' || r.match_response || isProxyRoute)) {
			push(nextDns, aaaaEmpty);
			insertedGlobal = true;
		}
		push(nextDns, r);
	}
	if (!insertedGlobal)
		push(nextDns, aaaaEmpty);
	cfg.dns.rules = nextDns;
}

function loadOverrides(overridePath) {
	const path = overridePath || getenv('OVERRIDE_FILE');
	if (!path)
		return null;
	const raw = fs.readfile(path);
	if (raw == null)
		fail('Could not read override file.');
	let ov;
	try {
		ov = json(raw);
	} catch (e) {
		fail('Invalid override JSON: ' + e);
	}
	return type(ov) == 'object' ? ov : null;
}

function cmdPrepare(src, dst, opts) {
	const cfg = loadConfig(src);
	rejectFakeIp(cfg);
	rejectSkeletonNodes(cfg);

	const uci = cursor();
	const ov = loadOverrides(opts?.override);
	const cfgOpt = (k, def) => ov?.[k] ?? uci.get('singgate', 'config', k) ?? def;
	const checkSkeleton = !!opts?.skeleton || getenv('CHECK_SKELETON') == '1';
	const tunDev = getenv('TUN_DEVICE') || 'singgate0';
	const coreMark = int(getenv('CORE_MARK') || '134217728');
	const coreLogFile = getenv('CORE_LOG_FILE');

	const activeNodeId = '' + cfgOpt('active_node', 'disabled');
	let builtNode = null;
	if (type(ov?.node) == 'object') {
		builtNode = compileNode(ov.node);
	} else if (activeNodeId != '' && activeNodeId != 'disabled') {
		const sec = uci.get_all('singgate', activeNodeId);
		if (type(sec) != 'object' || sec['.type'] != 'node')
			fail('Selected proxy node does not exist.');
		builtNode = compileNode(sec);
	} else if (checkSkeleton) {
		builtNode = {
			kind: 'outbound',
			data: { type: 'socks', tag: 'main-out', server: '127.0.0.1', server_port: 1080 }
		};
	} else {
		fail('No active proxy node selected.');
	}

	if (builtNode.kind == 'endpoint') {
		if (type(cfg.endpoints) != 'array')
			cfg.endpoints = [];
		push(cfg.endpoints, builtNode.data);
	} else {
		if (type(cfg.outbounds) != 'array')
			cfg.outbounds = [];
		push(cfg.outbounds, builtNode.data);
	}

	const inboundMode = lc(trim('' + cfgOpt('inbound_mode', 'tproxy')));
	if (inboundMode != 'tproxy' && inboundMode != 'tun')
		fail('Inbound mode must be "tproxy" or "tun".');

	const ipv6Support = cfgOpt('ipv6_support', '1') != '0';
	const keptInbounds = [];
	let dnsInPort = 0;
	if (type(cfg.inbounds) == 'array') {
		for (let ib in cfg.inbounds) {
			if (type(ib) != 'object')
				continue;
			if (ib.tag == 'dns-in' && type(ib.listen_port) == 'int' && ib.listen_port >= 1 && ib.listen_port <= 65535)
				dnsInPort = ib.listen_port;
			push(keptInbounds, ib);
		}
	}
	if (!dnsInPort) {
		dnsInPort = 1054;
		push(keptInbounds, {
			type: 'direct',
			tag: 'dns-in',
			listen: '127.0.0.1',
			listen_port: dnsInPort
		});
	}

	let proxyInbound;
	if (inboundMode == 'tproxy') {
		const tp = 7894;
		if (tp == dnsInPort)
			fail('TProxy listen port cannot conflict with dns-in port (' + dnsInPort + ').');
		proxyInbound = {
			type: 'tproxy',
			tag: 'tproxy-in',
			listen: ipv6Support ? '::' : '0.0.0.0',
			listen_port: tp
		};
	} else {
		proxyInbound = {
			type: 'tun',
			tag: 'tun-in',
			interface_name: tunDev,
			address: ipv6Support ? [ '172.19.0.1/30', 'fdfe:dcba:9876::1/126' ] : [ '172.19.0.1/30' ],
			mtu: 9000,
			auto_route: false,
			auto_redirect: false
		};
	}
	cfg.inbounds = [ proxyInbound, ...keptInbounds ];

	const panelEnabled = (getenv('PANEL_ENABLED') ?? cfgOpt('panel_enabled', '0')) == '1';
	const rawPort = int(getenv('PANEL_PORT') ?? cfgOpt('panel_port', '9091'));
	const panelPort = (rawPort >= 1 && rawPort <= 65535) ? rawPort : 9091;
	const panelSecret = getenv('PANEL_SECRET') ?? cfgOpt('panel_secret', '');

	let logLevel = lc(trim('' + cfgOpt('log_level', '')));
	if (index([ 'error', 'warn', 'info', 'debug' ], logLevel) < 0)
		logLevel = 'warn';
	cfg.log = {
		level: logLevel,
		timestamp: true
	};
	if (coreLogFile)
		cfg.log.output = coreLogFile;

	if (type(cfg.route) != 'object')
		cfg.route = {};
	cfg.route.default_mark = coreMark;

	if (type(cfg.experimental) != 'object')
		cfg.experimental = {};
	cfg.experimental.cache_file = {
		enabled: true,
		path: '/var/run/singgate/cache.db',
		store_dns: true
	};

	if (panelEnabled) {
		if (type(cfg.services) != 'array')
			cfg.services = [];
		const dashboard = {
			enabled: true,
			path: 'dashboard'
		};
		if (type(cfg.route.default_http_client) == 'string' && length(cfg.route.default_http_client))
			dashboard.http_client = cfg.route.default_http_client;
		else if (type(cfg.route.final) == 'string' && length(cfg.route.final))
			dashboard.http_client = { detour: cfg.route.final };
		push(cfg.services, {
			type: 'api',
			tag: 'singgate-api',
			listen: '0.0.0.0',
			listen_port: panelPort,
			secret: panelSecret,
			dashboard
		});
	}

	injectDomains(cfg, uci, ipv6Support);

	const serialized = sprintf('%.2J\n', cfg);
	if (fs.writefile(dst, serialized) != length(serialized))
		fail('Could not write runtime configuration.');
}

function emitAclDispatch(lines, aclMode, acl, gcl, targetChain, directMarkExpr) {
	const retDirect = directMarkExpr ? (directMarkExpr + ' return') : 'return';
	if (aclMode == 'bypass') {
		if (length(acl.macs)) push(lines, '\t\tether saddr @acl_mac ' + retDirect);
		if (length(acl.ip4s)) push(lines, '\t\tip saddr @acl_ip4 ' + retDirect);
		if (length(acl.ip6s)) push(lines, '\t\tip6 saddr @acl_ip6 ' + retDirect);
		push(lines, '\t\tgoto ' + targetChain);
	} else if (aclMode == 'proxy') {
		if (length(acl.macs)) push(lines, '\t\tether saddr @acl_mac goto ' + targetChain);
		if (length(acl.ip4s)) push(lines, '\t\tip saddr @acl_ip4 goto ' + targetChain);
		if (length(acl.ip6s)) push(lines, '\t\tip6 saddr @acl_ip6 goto ' + targetChain);
		if (length(gcl.macs)) push(lines, '\t\tether saddr @global_mac goto ' + targetChain);
		if (length(gcl.ip4s)) push(lines, '\t\tip saddr @global_ip4 goto ' + targetChain);
		if (length(gcl.ip6s)) push(lines, '\t\tip6 saddr @global_ip6 goto ' + targetChain);
		if (directMarkExpr) push(lines, '\t\t' + directMarkExpr);
	} else {
		push(lines, '\t\tgoto ' + targetChain);
	}
}

function cmdFirewall(src, dst) {
	const cfg = loadConfig(src);
	const info = inspectFields(cfg);
	const uci = cursor();
	const tunDev = getenv('TUN_DEVICE') || 'singgate0';
	const tunMark = getenv('TUN_MARK') || '0x10000000';
	const coreMark = getenv('CORE_MARK') || '0x08000000';
	const ctDirectMark = getenv('CT_DIRECT_MARK') || '0x20000000';
	const ctProxyMark = getenv('CT_PROXY_MARK') || '0x40000000';
	const ctDirectSet = 'ct mark set ct mark | ' + ctDirectMark;
	const ctProxySet = 'ct mark set ct mark | ' + ctProxyMark;

	// Ports (single ports or start-end ranges)
	const rawPorts = uci.get('singgate', 'config', 'ports') || trim(fs.readfile(DEFAULT_PORTS_FILE) || '');
	const portList = unique(filter(map(splitTokens(rawPorts), p => parsePortRange(p, '-', false)), p => p != null));
	if (!length(portList))
		fail('No valid proxy ports configured.');

	// LAN interfaces
	let rawIfaces = splitTokens(uci.get('singgate', 'config', 'listen_interfaces'));
	if (!length(rawIfaces)) {
		const bus = connect();
		const lan = bus?.call('network.interface.lan', 'status');
		if (lan?.l3_device)
			rawIfaces = [ lan.l3_device ];
	}
	const lanDevs = unique(filter(rawIfaces, dev =>
		dev != 'lo' && dev != tunDev && dev != 'mimogate0' && match(dev, /^[a-zA-Z0-9_.:@-]+$/) != null
	));
	if (!length(lanDevs))
		fail('No valid LAN listen interface found.');
	const lanDevExpr = join(', ', map(lanDevs, d => '"' + d + '"'));

	// ACL & global proxy clients
	let aclMode = uci.get('singgate', 'config', 'acl_mode') || 'all';
	if (aclMode != 'bypass' && aclMode != 'proxy')
		aclMode = 'all';

	const acl = aclMode != 'all' ? parseClientSets(uci, [ 'acl_mac', 'acl_ipv4', 'acl_ipv6' ]) : { macs: [], ip4s: [], ip6s: [] };
	const gcl = parseClientSets(uci, [ 'global_clients' ]);

	// IPv6 & QUIC policy
	const ipv6Support = uci.get('singgate', 'config', 'ipv6_support') != '0';
	const quicReject = uci.get('singgate', 'config', 'quic_reject') != '0';
	let ipv6Bypass = '';
	let ipv6Reject = '';
	let ipv6Enable = 0;
	if (!ipv6Support) {
		ipv6Reject = 'meta nfproto ipv6 reject';
	} else if ((info.proxyMode == 'tproxy' && info.tproxyIpv6 == 1) || (info.proxyMode == 'tun' && info.tunIpv6 == 1)) {
		ipv6Enable = 1;
	} else {
		ipv6Bypass = 'meta nfproto ipv6 ' + ctDirectSet + ' return';
	}

	const lists = loadRuleLists();
	const hasDirectDom = length(lists.direct.domains) > 0;
	const hasProxyDom = length(lists.proxy.domains) > 0;

	const rawDnsmasqPort = uci.get_first('dhcp', 'dnsmasq', 'port');
	const dnsmasqPort = (rawDnsmasqPort == null || rawDnsmasqPort == '') ? 53 : (match(rawDnsmasqPort, /^[0-9]+$/) ? int(rawDnsmasqPort) : 0);

	const emitBypassChain = (target, name, terminal, isLan) => {
		const doChain = name + '_do';
		push(target, '\tchain ' + name + ' {');
		if (ipv6Bypass)
			push(target, '\t\t' + ipv6Bypass);
		push(target,
			'\t\tfib daddr type { local, broadcast, multicast, anycast } ' + ctDirectSet + ' return',
			'\t\tip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } ' + ctDirectSet + ' return',
			'\t\tip6 daddr { ::/128, ::1, 2001::/32, fc00::/7, fe80::/10, ff00::/8 } ' + ctDirectSet + ' return'
		);
		if (isLan) {
			if (length(gcl.macs)) push(target, '\t\tether saddr @global_mac goto ' + doChain);
			if (length(gcl.ip4s)) push(target, '\t\tip saddr @global_ip4 goto ' + doChain);
			if (length(gcl.ip6s)) push(target, '\t\tip6 saddr @global_ip6 goto ' + doChain);
		}
		if (length(lists.direct.ip4)) push(target, '\t\tip daddr @force_direct4 ' + ctDirectSet + ' return');
		if (length(lists.direct.ip6)) push(target, '\t\tip6 daddr @force_direct6 ' + ctDirectSet + ' return');
		if (hasDirectDom) push(target, '\t\tip daddr @force_direct_dyn4 ' + ctDirectSet + ' return', '\t\tip6 daddr @force_direct_dyn6 ' + ctDirectSet + ' return');
		if (length(lists.proxy.ip4)) push(target, '\t\tip daddr @force_proxy4 goto ' + doChain);
		if (length(lists.proxy.ip6)) push(target, '\t\tip6 daddr @force_proxy6 goto ' + doChain);
		if (hasProxyDom) push(target, '\t\tip daddr @force_proxy_dyn4 goto ' + doChain, '\t\tip6 daddr @force_proxy_dyn6 goto ' + doChain);
		push(target,
			'\t\tip daddr @cn4 ' + ctDirectSet + ' return',
			'\t\tip6 daddr @cn6 ' + ctDirectSet + ' return',
			'\t\tgoto ' + doChain,
			'\t}',
			'\tchain ' + doChain + ' {'
		);
		if (ipv6Reject)
			push(target, '\t\t' + ipv6Reject);
		if (quicReject)
			push(target, '\t\tudp dport { 80, 443 } reject');
		push(target, '\t\t' + ctProxySet, '\t\t' + terminal, '\t}');
	};

	const lines = [
		'table inet singgate {',
		'\tset ports { type inet_service; flags interval; auto-merge; elements = { ' + join(', ', portList) + ' }; }',
		'\tset cn4 { type ipv4_addr; flags interval; auto-merge; }',
		'\tset cn6 { type ipv6_addr; flags interval; auto-merge; }'
	];
	const addSet = (name, typeDef, elems) => {
		if (length(elems))
			push(lines, '\tset ' + name + ' { ' + typeDef + '; elements = { ' + join(', ', elems) + ' }; }');
	};
	const v4Def = 'type ipv4_addr; flags interval; auto-merge';
	const v6Def = 'type ipv6_addr; flags interval; auto-merge';
	addSet('force_direct4', v4Def, lists.direct.ip4);
	addSet('force_direct6', v6Def, lists.direct.ip6);
	if (hasDirectDom) push(lines, '\tset force_direct_dyn4 { type ipv4_addr; flags timeout; timeout 6h; }', '\tset force_direct_dyn6 { type ipv6_addr; flags timeout; timeout 6h; }');
	addSet('force_proxy4', v4Def, lists.proxy.ip4);
	addSet('force_proxy6', v6Def, lists.proxy.ip6);
	if (hasProxyDom) push(lines, '\tset force_proxy_dyn4 { type ipv4_addr; flags timeout; timeout 6h; }', '\tset force_proxy_dyn6 { type ipv6_addr; flags timeout; timeout 6h; }');
	addSet('acl_mac', 'type ether_addr', acl.macs);
	addSet('acl_ip4', v4Def, acl.ip4s);
	addSet('acl_ip6', v6Def, acl.ip6s);
	addSet('global_mac', 'type ether_addr', gcl.macs);
	addSet('global_ip4', v4Def, gcl.ip4s);
	addSet('global_ip6', v6Def, gcl.ip6s);

	if (info.proxyMode == 'tproxy') {
		push(lines,
			'\tchain tproxy_do {',
			'\t\tmeta mark set meta mark | ' + tunMark,
			'\t\tmeta nfproto ipv4 meta l4proto tcp tproxy ip to :' + info.tproxyPort + ' accept',
			'\t\tmeta nfproto ipv4 meta l4proto udp tproxy ip to :' + info.tproxyPort + ' accept'
		);
		if (ipv6Enable) {
			push(lines,
				'\t\tmeta nfproto ipv6 meta l4proto tcp tproxy ip6 to :' + info.tproxyPort + ' accept',
				'\t\tmeta nfproto ipv6 meta l4proto udp tproxy ip6 to :' + info.tproxyPort + ' accept'
			);
		}
		push(lines, '\t}');
		emitBypassChain(lines, 'bypass', 'goto tproxy_do', true);
		emitBypassChain(lines, 'bypass_out', 'meta mark set meta mark | ' + tunMark, false);
	} else {
		emitBypassChain(lines, 'bypass', 'meta mark set meta mark | ' + tunMark, true);
	}

	push(lines,
		'\tchain lan_proxy {',
		'\t\tudp dport { 67, 68, 546, 547 } ' + ctDirectSet + ' return'
	);
	if (length(gcl.macs)) push(lines, '\t\tether saddr @global_mac goto bypass');
	if (length(gcl.ip4s)) push(lines, '\t\tip saddr @global_ip4 goto bypass');
	if (length(gcl.ip6s)) push(lines, '\t\tip6 saddr @global_ip6 goto bypass');
	push(lines,
		'\t\tth dport @ports goto bypass',
		'\t\t' + ctDirectSet,
		'\t}',
		'\tchain prerouting {',
		'\t\ttype filter hook prerouting priority -90; policy accept;'
	);
	if (info.proxyMode == 'tproxy')
		push(lines, '\t\tiifname "lo" meta mark & ' + tunMark + ' != 0 meta l4proto { tcp, udp } goto tproxy_do');
	push(lines,
		'\t\tct status dnat return',
		'\t\tiifname != { ' + lanDevExpr + ' } return',
		'\t\tmeta l4proto != { tcp, udp } return',
		'\t\tct direction reply return',
		'\t\tct mark & ' + ctDirectMark + ' != 0 return'
	);
	if (ipv6Reject)
		push(lines, '\t\tct mark & ' + ctProxyMark + ' != 0 ' + ipv6Reject);
	if (quicReject)
		push(lines, '\t\tct mark & ' + ctProxyMark + ' != 0 udp dport { 80, 443 } reject');
	if (info.proxyMode == 'tproxy')
		push(lines, '\t\tct mark & ' + ctProxyMark + ' != 0 goto tproxy_do');
	else
		push(lines, '\t\tct mark & ' + ctProxyMark + ' != 0 meta mark set meta mark | ' + tunMark + ' return');
	emitAclDispatch(lines, aclMode, acl, gcl, 'lan_proxy', ctDirectSet);
	push(lines, '\t}');

	if (info.dnsPort >= 1 && dnsmasqPort >= 1 && dnsmasqPort <= 65535) {
		push(lines,
			'\tchain dns_hijack_do {',
			'\t\tmeta nfproto { ipv4, ipv6 } udp dport 53 redirect to :' + dnsmasqPort,
			'\t\tmeta nfproto { ipv4, ipv6 } tcp dport 53 redirect to :' + dnsmasqPort,
			'\t}',
			'\tchain dns_hijack {',
			'\t\ttype nat hook prerouting priority dstnat; policy accept;',
			'\t\tiifname != { ' + lanDevExpr + ' } return',
			'\t\tfib daddr type local return',
			'\t\tmeta l4proto != { tcp, udp } return',
			'\t\tth dport != 53 return'
		);
		emitAclDispatch(lines, aclMode, acl, gcl, 'dns_hijack_do', null);
		push(lines, '\t}');
	}

	const outChain = (info.proxyMode == 'tproxy') ? 'bypass_out' : 'bypass';
	push(lines,
		'\tchain output {',
		'\t\ttype route hook output priority mangle; policy accept;',
		'\t\tmeta mark & ' + coreMark + ' != 0 return',
		'\t\tmeta l4proto != { tcp, udp } return',
		'\t\tct direction reply return',
		'\t\tct mark & ' + ctDirectMark + ' != 0 return'
	);
	if (ipv6Reject)
		push(lines, '\t\tct mark & ' + ctProxyMark + ' != 0 ' + ipv6Reject);
	if (quicReject)
		push(lines, '\t\tct mark & ' + ctProxyMark + ' != 0 udp dport { 80, 443 } reject');
	push(lines,
		'\t\tct mark & ' + ctProxyMark + ' != 0 meta mark set meta mark | ' + tunMark + ' return',
		'\t\tudp dport { 67, 123, 547 } ' + ctDirectSet + ' return',
		'\t\tth dport @ports goto ' + outChain,
		'\t\t' + ctDirectSet,
		'\t}',
		'}'
	);

	if (fs.stat(CN_CACHE)?.size)
		push(lines, 'include "' + CN_CACHE + '"');
	else if (fs.stat(CN_DEFAULT)?.size)
		push(lines, 'include "' + CN_DEFAULT + '"');

	const rules = join('\n', lines) + '\n';
	if (fs.writefile(dst, rules) != length(rules))
		fail('Could not write nftables rules.');

	print(sprintf("PROXY_MODE='%s'\nIPV6_ENABLE=%d\nDNS_PORT=%d\n",
		info.proxyMode, ipv6Enable, info.dnsPort));
}

function cmdBuildCnNft(src, dst) {
	const raw = fs.readfile(src);
	if (raw == null)
		fail('Could not read decompiled rule-set JSON.');
	let data;
	try {
		data = json(raw);
	} catch (e) {
		fail('Invalid decompiled rule-set JSON.');
	}
	if (type(data) != 'object' || type(data.rules) != 'array')
		fail('Decompiled rule-set has no rules array.');

	const v4 = [];
	const v6 = [];
	for (let rule in data.rules) {
		if (type(rule) != 'object' || rule.ip_cidr == null)
			continue;
		const list = type(rule.ip_cidr) == 'array' ? rule.ip_cidr : [ rule.ip_cidr ];
		for (let item in list) {
			if (validIpOrCidr4(item))
				push(v4, index(item, '/') >= 0 ? item : item + '/32');
			else if (validIpOrCidr6(item))
				push(v6, index(item, '/') >= 0 ? item : item + '/128');
			else
				fail('Invalid CIDR entry in rule-set.');
		}
	}
	if (!length(v4) || !length(v6))
		fail('Rule-set is missing IPv4 or IPv6 ranges.');

	const lines = [
		'# source: SagerNet/sing-geoip (geoip-cn.srs)',
		'table inet singgate {',
		'\tset cn4 {',
		'\t\ttype ipv4_addr',
		'\t\tflags interval',
		'\t\tauto-merge',
		'\t\telements = {'
	];
	for (let i = 0; i < length(v4); i++)
		push(lines, '\t\t\t' + v4[i] + (i + 1 < length(v4) ? ',' : ''));
	push(lines, '\t\t}', '\t}', '\tset cn6 {', '\t\ttype ipv6_addr', '\t\tflags interval', '\t\tauto-merge', '\t\telements = {');
	for (let i = 0; i < length(v6); i++)
		push(lines, '\t\t\t' + v6[i] + (i + 1 < length(v6) ? ',' : ''));
	push(lines, '\t\t}', '\t}', '}', '');

	const content = join('\n', lines);
	if (fs.writefile(dst, content) != length(content))
		fail('Could not write cn.nft.');
}

const cmd = ARGV[0];
if (cmd == 'prepare') {
	const opts = { skeleton: false, override: null };
	const pos = [];
	for (let i = 1; i < length(ARGV); i++) {
		if (ARGV[i] == '--skeleton')
			opts.skeleton = true;
		else if (ARGV[i] == '--override' && i + 1 < length(ARGV))
			opts.override = ARGV[++i];
		else
			push(pos, ARGV[i]);
	}
	if (length(pos) != 2)
		fail('Usage: config-helper.uc prepare [--skeleton] [--override file] <src> <dst>');
	cmdPrepare(pos[0], pos[1], opts);
} else if (cmd == 'firewall' && length(ARGV) == 3)
	cmdFirewall(ARGV[1], ARGV[2]);
else if (cmd == 'build-cn-nft' && length(ARGV) == 3)
	cmdBuildCnNft(ARGV[1], ARGV[2]);
else if (cmd == 'dnsmasq-domains' && length(ARGV) == 1)
	cmdDnsmasqDomains();
else if (cmd == 'validate-domains' && length(ARGV) == 3)
	cmdValidateDomains(ARGV[1], ARGV[2]);
else
	fail('Usage: config-helper.uc <prepare [--skeleton] [--override file] src dst | firewall src dst | build-cn-nft src dst | dnsmasq-domains | validate-domains direct proxy>');
