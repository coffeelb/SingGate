#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';

const DEFAULT_PORTS_FILE = '/usr/share/singgate/proxy-ports.default';
const CN_CACHE = '/etc/singgate/cn.nft';
const CN_DEFAULT = '/usr/share/singgate/cn.nft';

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

function validIpOrCidr4(s) {
	return type(s) == 'string' && match(s, /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/) != null;
}

function validIpOrCidr6(s) {
	return type(s) == 'string' && index(s, ':') >= 0 && match(s, /^[0-9a-fA-F:]+(\/[0-9]+)?$/) != null;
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

function validateOutbounds(cfg) {
	const nonProxy = [ 'direct', 'block', 'dns', 'selector', 'urltest' ];
	let validOutbounds = 0;

	if (type(cfg.outbounds) == 'array') {
		for (let ob in cfg.outbounds) {
			if (type(ob) != 'object' || type(ob.type) != 'string')
				continue;
			const t = lc(ob.type);
			if (index(nonProxy, t) >= 0)
				continue;
			if (type(ob.peers) == 'array') {
				if (hasValidPeers(ob.peers))
					validOutbounds++;
			} else if (ob.server != null) {
				if (!isPlaceholderHost(ob.server))
					validOutbounds++;
			} else if (t == 'tor' || t == 'tailscale') {
				validOutbounds++;
			}
		}
	}

	if (type(cfg.endpoints) == 'array') {
		for (let ep in cfg.endpoints) {
			if (type(ep) != 'object' || type(ep.type) != 'string')
				continue;
			const t = lc(ep.type);
			if (match(t, /-server$/))
				continue;
			if (type(ep.peers) == 'array' || type(ep.servers) == 'array') {
				if (hasValidPeers(ep.peers) || hasValidPeers(ep.servers))
					validOutbounds++;
			} else if (ep.server != null) {
				if (!isPlaceholderHost(ep.server))
					validOutbounds++;
			} else if (t == 'tailscale') {
				validOutbounds++;
			}
		}
	}

	if (!validOutbounds)
		fail('No valid proxy nodes configured. Replace the template placeholder with a real server.');
}

function cmdPrepare(src, dst) {
	const cfg = loadConfig(src);
	rejectFakeIp(cfg);
	validateOutbounds(cfg);

	if (type(cfg.inbounds) != 'array')
		fail('Configuration must define an inbounds array with a single tun or tproxy inbound.');

	let tunCount = 0;
	let tunInbound = null;
	let tproxyCount = 0;
	let tproxyInbound = null;
	for (let ib in cfg.inbounds) {
		if (type(ib) != 'object')
			continue;
		if (ib.type == 'tun') {
			tunCount++;
			tunInbound = ib;
		} else if (ib.type == 'tproxy') {
			tproxyCount++;
			tproxyInbound = ib;
		}
	}
	if (!((tunCount == 1 && tproxyCount == 0) || (tproxyCount == 1 && tunCount == 0)))
		fail('Use a JSON configuration with a single tun or tproxy inbound.');

	if (tproxyInbound != null) {
		const tp = tproxyInbound.listen_port;
		if (type(tp) != 'int' || tp < 1 || tp > 65535)
			fail('tproxy inbound must specify a valid listen_port (1-65535).');
		if (tproxyInbound.network != null && tproxyInbound.network != '') {
			const nets = type(tproxyInbound.network) == 'array' ? tproxyInbound.network : [ tproxyInbound.network ];
			if (index(nets, 'tcp') < 0 || index(nets, 'udp') < 0)
				fail('tproxy inbound must accept both tcp and udp (omit "network").');
		}
		if (tproxyInbound.listen == null || tproxyInbound.listen == '')
			tproxyInbound.listen = '::';
	}

	const uci = cursor();
	const tunDev = getenv('TUN_DEVICE') || 'singgate0';
	const coreMark = int(getenv('CORE_MARK') || '134217728');
	const coreLogFile = getenv('CORE_LOG_FILE');
	const panelEnabled = (getenv('PANEL_ENABLED') ?? uci.get('singgate', 'config', 'panel_enabled')) == '1';
	const rawPort = int(getenv('PANEL_PORT') ?? uci.get('singgate', 'config', 'panel_port') ?? '9091');
	const panelPort = (rawPort >= 1 && rawPort <= 65535) ? rawPort : 9091;
	const panelSecret = getenv('PANEL_SECRET') ?? uci.get('singgate', 'config', 'panel_secret') ?? '';

	if (coreLogFile) {
		if (type(cfg.log) != 'object')
			cfg.log = {};
		cfg.log.output = coreLogFile;
	} else if (type(cfg.log) == 'object') {
		delete cfg.log.output;
	}

	if (tunInbound != null) {
		tunInbound.interface_name = tunDev;
		tunInbound.auto_route = false;
		tunInbound.auto_redirect = false;
	}

	if (type(cfg.route) != 'object')
		cfg.route = {};
	cfg.route.default_mark = coreMark;

	if (type(cfg.experimental) == 'object')
		delete cfg.experimental.clash_api;

	if (type(cfg.services) == 'array') {
		const kept = filter(cfg.services, svc => type(svc) != 'object' || svc.type != 'api');
		if (length(kept))
			cfg.services = kept;
		else
			delete cfg.services;
	}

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

	const serialized = sprintf('%.2J\n', cfg);
	if (fs.writefile(dst, serialized) != length(serialized))
		fail('Could not write runtime configuration.');
}

function cmdInspect(src) {
	const cfg = loadConfig(src);
	const uci = cursor();
	const info = inspectFields(cfg);
	const ipv6Support = uci.get('singgate', 'config', 'ipv6_support') != '0';
	const ipv6Enable = ipv6Support && ((info.proxyMode == 'tproxy' && info.tproxyIpv6 == 1) || (info.proxyMode == 'tun' && info.tunIpv6 == 1)) ? 1 : 0;

	print(sprintf("PROXY_MODE='%s'\nIPV6_ENABLE=%d\nDNS_PORT=%d\n",
		info.proxyMode, ipv6Enable, info.dnsPort));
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

function emitAclDispatch(lines, aclMode, hasMac, hasIp4, hasIp6, targetChain) {
	if (aclMode == 'bypass') {
		if (hasMac) push(lines, '\t\tether saddr @acl_mac return');
		if (hasIp4) push(lines, '\t\tip saddr @acl_ip4 return');
		if (hasIp6) push(lines, '\t\tip6 saddr @acl_ip6 return');
		push(lines, '\t\tgoto ' + targetChain);
	} else if (aclMode == 'proxy') {
		if (hasMac) push(lines, '\t\tether saddr @acl_mac goto ' + targetChain);
		if (hasIp4) push(lines, '\t\tip saddr @acl_ip4 goto ' + targetChain);
		if (hasIp6) push(lines, '\t\tip6 saddr @acl_ip6 goto ' + targetChain);
	} else {
		push(lines, '\t\tgoto ' + targetChain);
	}
}

function cmdFirewall(src) {
	const cfg = loadConfig(src);
	const info = inspectFields(cfg);
	const uci = cursor();
	const tunDev = getenv('TUN_DEVICE') || 'singgate0';
	const tunMark = getenv('TUN_MARK') || '0x10000000';
	const coreMark = getenv('CORE_MARK') || '0x08000000';

	// Ports
	const rawPorts = uci.get('singgate', 'config', 'ports') || trim(fs.readfile(DEFAULT_PORTS_FILE) || '');
	const portList = unique(filter(map(splitTokens(rawPorts), p => {
		const n = match(p, /^[0-9]+$/) ? int(p) : 0;
		return (n >= 1 && n <= 65535) ? sprintf('%d', n) : null;
	}), p => p != null));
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

	// ACL
	let aclMode = uci.get('singgate', 'config', 'acl_mode') || 'all';
	if (aclMode != 'bypass' && aclMode != 'proxy')
		aclMode = 'all';

	const aclMacs = [];
	const aclIp4s = [];
	const aclIp6s = [];
	if (aclMode != 'all') {
		for (let opt in [ 'acl_mac', 'acl_ipv4', 'acl_ipv6' ]) {
			for (let raw in splitTokens(uci.get('singgate', 'config', opt))) {
				const item = lc(raw);
				if (match(item, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/))
					push(aclMacs, item);
				else if (validIpOrCidr6(item))
					push(aclIp6s, item);
				else if (validIpOrCidr4(item))
					push(aclIp4s, item);
			}
		}
	}
	const macSet = unique(aclMacs);
	const ip4Set = unique(aclIp4s);
	const ip6Set = unique(aclIp6s);

	// IPv6 & QUIC policy
	const ipv6Support = uci.get('singgate', 'config', 'ipv6_support') != '0';
	const quicReject = uci.get('singgate', 'config', 'quic_reject') != '0';
	let ipv6Bypass = '';
	let ipv6Reject = '';
	let tproxyHasV6 = false;
	if (!ipv6Support) {
		ipv6Reject = 'meta nfproto ipv6 reject';
	} else if ((info.proxyMode == 'tproxy' && info.tproxyIpv6 == 1) || (info.proxyMode == 'tun' && info.tunIpv6 == 1)) {
		tproxyHasV6 = (info.proxyMode == 'tproxy');
	} else {
		ipv6Bypass = 'meta nfproto ipv6 return';
	}

	const rawDnsmasqPort = uci.get_first('dhcp', 'dnsmasq', 'port');
	const dnsmasqPort = (rawDnsmasqPort == null || rawDnsmasqPort == '') ? 53 : (match(rawDnsmasqPort, /^[0-9]+$/) ? int(rawDnsmasqPort) : 0);

	const emitBypassChain = (target, name, terminal) => {
		push(target, '\tchain ' + name + ' {');
		if (ipv6Bypass)
			push(target, '\t\t' + ipv6Bypass);
		push(target,
			'\t\tct direction reply return',
			'\t\tfib daddr type { local, broadcast, multicast, anycast } return',
			'\t\tip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } return',
			'\t\tip6 daddr { ::/128, ::1, 2001::/32, fc00::/7, fe80::/10, ff00::/8 } return',
			'\t\tip daddr @cn4 counter return',
			'\t\tip6 daddr @cn6 counter return'
		);
		if (ipv6Reject)
			push(target, '\t\t' + ipv6Reject);
		if (quicReject)
			push(target, '\t\tudp dport { 80, 443 } reject');
		push(target, '\t\t' + terminal, '\t}');
	};

	const lines = [
		'table inet singgate {',
		'\tset ports { type inet_service; elements = { ' + join(', ', portList) + ' }; }',
		'\tset cn4 { type ipv4_addr; flags interval; auto-merge; }',
		'\tset cn6 { type ipv6_addr; flags interval; auto-merge; }'
	];
	if (length(macSet))
		push(lines, '\tset acl_mac { type ether_addr; elements = { ' + join(', ', macSet) + ' }; }');
	if (length(ip4Set))
		push(lines, '\tset acl_ip4 { type ipv4_addr; flags interval; auto-merge; elements = { ' + join(', ', ip4Set) + ' }; }');
	if (length(ip6Set))
		push(lines, '\tset acl_ip6 { type ipv6_addr; flags interval; auto-merge; elements = { ' + join(', ', ip6Set) + ' }; }');

	if (info.proxyMode == 'tproxy') {
		push(lines,
			'\tchain tproxy_do {',
			'\t\tmeta mark set meta mark | ' + tunMark,
			'\t\tmeta nfproto ipv4 meta l4proto tcp tproxy ip to :' + info.tproxyPort + ' accept',
			'\t\tmeta nfproto ipv4 meta l4proto udp tproxy ip to :' + info.tproxyPort + ' accept'
		);
		if (tproxyHasV6) {
			push(lines,
				'\t\tmeta nfproto ipv6 meta l4proto tcp tproxy ip6 to :' + info.tproxyPort + ' accept',
				'\t\tmeta nfproto ipv6 meta l4proto udp tproxy ip6 to :' + info.tproxyPort + ' accept'
			);
		}
		push(lines, '\t}');
		emitBypassChain(lines, 'bypass', 'goto tproxy_do');
		emitBypassChain(lines, 'bypass_out', 'meta mark set meta mark | ' + tunMark);
	} else {
		emitBypassChain(lines, 'bypass', 'meta mark set meta mark | ' + tunMark);
	}

	push(lines,
		'\tchain lan_proxy {',
		'\t\tmeta l4proto { tcp, udp } th dport @ports goto bypass',
		'\t}',
		'\tchain prerouting {',
		'\t\ttype filter hook prerouting priority -90; policy accept;'
	);
	if (info.proxyMode == 'tproxy')
		push(lines, '\t\tiifname "lo" meta mark & ' + tunMark + ' != 0 meta l4proto { tcp, udp } goto tproxy_do');
	push(lines,
		'\t\tct status dnat return',
		'\t\tiifname != { ' + lanDevExpr + ' } return'
	);
	emitAclDispatch(lines, aclMode, length(macSet) > 0, length(ip4Set) > 0, length(ip6Set) > 0, 'lan_proxy');
	push(lines, '\t}');

	if (info.dnsPort >= 1 && dnsmasqPort >= 1 && dnsmasqPort <= 65535) {
		push(lines,
			'\tchain dns_hijack_do {',
			'\t\tmeta nfproto { ipv4, ipv6 } udp dport 53 counter redirect to :' + dnsmasqPort,
			'\t\tmeta nfproto { ipv4, ipv6 } tcp dport 53 counter redirect to :' + dnsmasqPort,
			'\t}',
			'\tchain dns_hijack {',
			'\t\ttype nat hook prerouting priority dstnat; policy accept;',
			'\t\tiifname != { ' + lanDevExpr + ' } return',
			'\t\tfib daddr type local return',
			'\t\tmeta l4proto != { tcp, udp } return',
			'\t\tth dport != 53 return'
		);
		emitAclDispatch(lines, aclMode, length(macSet) > 0, length(ip4Set) > 0, length(ip6Set) > 0, 'dns_hijack_do');
		push(lines, '\t}');
	}

	const outChain = (info.proxyMode == 'tproxy') ? 'bypass_out' : 'bypass';
	push(lines,
		'\tchain output {',
		'\t\ttype route hook output priority mangle; policy accept;',
		'\t\tmeta mark & ' + coreMark + ' != 0 return',
		'\t\tudp dport { 67, 123, 547 } return',
		'\t\tmeta l4proto { tcp, udp } th dport @ports goto ' + outChain,
		'\t}',
		'}'
	);

	if (fs.stat(CN_CACHE)?.size)
		push(lines, 'include "' + CN_CACHE + '"');
	else if (fs.stat(CN_DEFAULT)?.size)
		push(lines, 'include "' + CN_DEFAULT + '"');

	print(join('\n', lines) + '\n');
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
if (cmd == 'prepare' && length(ARGV) == 3)
	cmdPrepare(ARGV[1], ARGV[2]);
else if (cmd == 'inspect' && length(ARGV) == 2)
	cmdInspect(ARGV[1]);
else if (cmd == 'firewall' && length(ARGV) == 2)
	cmdFirewall(ARGV[1]);
else if (cmd == 'build-cn-nft' && length(ARGV) == 3)
	cmdBuildCnNft(ARGV[1], ARGV[2]);
else
	fail('Usage: config-helper.uc <prepare src dst | inspect src | firewall src | build-cn-nft src dst>');
