#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';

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
			if (escaped) {
				escaped = false;
			} else if (c == '\\') {
				escaped = true;
			} else if (c == '"') {
				inStr = false;
			}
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

function cmdPrepare(src, dst) {
	const cfg = loadConfig(src);
	if (type(cfg.log) == 'object' && cfg.log.output != null && cfg.log.output != '')
		fail('Remove log.output. SingGate manages its own log file.');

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
			let hasTcp = false, hasUdp = false;
			for (let n in nets) {
				if (n == 'tcp') hasTcp = true;
				else if (n == 'udp') hasUdp = true;
			}
			if (!hasTcp || !hasUdp)
				fail('tproxy inbound must accept both tcp and udp (omit "network").');
		}
	}

	const tunDev = getenv('TUN_DEVICE') || 'singgate0';
	const coreMark = int(getenv('CORE_MARK') || '134217728');
	const panelEnabled = getenv('PANEL_ENABLED') == '1';
	const panelPort = int(getenv('PANEL_PORT') || '9091');
	const panelSecret = getenv('PANEL_SECRET') || '';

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
		const kept = [];
		for (let svc in cfg.services) {
			if (type(svc) != 'object' || svc.type != 'api')
				push(kept, svc);
		}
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
		if (!cfg.route.default_http_client && type(cfg.route.final) == 'string' && length(cfg.route.final))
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

function validCidr4(s) {
	return type(s) == 'string' && match(s, /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/) != null;
}

function validCidr6(s) {
	return type(s) == 'string' && index(s, ':') >= 0 && match(s, /^[0-9a-fA-F:]+\/[0-9]+$/) != null;
}

function collectHijackDnsInbounds(rules, out) {
	if (type(rules) != 'array')
		return;
	for (let rule in rules) {
		if (type(rule) != 'object')
			continue;
		if (rule.action == 'hijack-dns' && rule.inbound != null) {
			const list = type(rule.inbound) == 'array' ? rule.inbound : [ rule.inbound ];
			for (let tag in list) {
				if (type(tag) == 'string' && length(tag))
					out[tag] = true;
			}
		}
		if (type(rule.rules) == 'array')
			collectHijackDnsInbounds(rule.rules, out);
	}
}

function cmdInspect(src) {
	const cfg = loadConfig(src);
	let dnsPort = 0;
	let proxyMode = 'tun';
	let tproxyPort = 0;
	let tproxyIpv6 = 1;

	const dnsTags = {};
	if (type(cfg.route) == 'object')
		collectHijackDnsInbounds(cfg.route.rules, dnsTags);

	if (type(cfg.inbounds) == 'array') {
		for (let ib in cfg.inbounds) {
			if (type(ib) != 'object')
				continue;
			if (ib.type == 'tproxy' && type(ib.listen_port) == 'int') {
				proxyMode = 'tproxy';
				tproxyPort = ib.listen_port;
				if (type(ib.listen) == 'string' && match(ib.listen, /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/))
					tproxyIpv6 = 0;
			}
			if (ib.tag == 'dns-in' && type(ib.listen_port) == 'int')
				dnsPort = ib.listen_port;
		}
		if (!dnsPort) {
			for (let ib in cfg.inbounds) {
				if (type(ib) == 'object' && ib.type == 'direct' &&
				    type(ib.tag) == 'string' && dnsTags[ib.tag] &&
				    type(ib.listen_port) == 'int') {
					dnsPort = ib.listen_port;
					break;
				}
			}
		}
	}
	if (dnsPort < 1 || dnsPort > 65535)
		dnsPort = 0;

	let fake4 = '';
	let fake6 = '';
	if (type(cfg.dns) == 'object') {
		if (type(cfg.dns.servers) == 'array') {
			for (let srv in cfg.dns.servers) {
				if (type(srv) == 'object' && srv.type == 'fakeip') {
					if (validCidr4(srv.inet4_range))
						fake4 = srv.inet4_range;
					if (validCidr6(srv.inet6_range))
						fake6 = srv.inet6_range;
					if (!fake4 && !fake6) {
						fake4 = '198.18.0.0/15';
						fake6 = 'fc00::/18';
					}
					break;
				}
			}
		}
		if (!fake4 && !fake6 && type(cfg.dns.fakeip) == 'object' && cfg.dns.fakeip.enabled === true) {
			fake4 = validCidr4(cfg.dns.fakeip.inet4_range) ? cfg.dns.fakeip.inet4_range : '198.18.0.0/15';
			fake6 = validCidr6(cfg.dns.fakeip.inet6_range) ? cfg.dns.fakeip.inet6_range : '';
		}
	}

	print(sprintf('PROXY_MODE=%s\nTPROXY_PORT=%d\nTPROXY_IPV6=%d\nDNS_PORT=%d\nFAKEIP4=%s\nFAKEIP6=%s\n',
		proxyMode, tproxyPort, tproxyIpv6, dnsPort, fake4, fake6));
}

function validIpOrCidr4(s) {
	return type(s) == 'string' && match(s, /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/) != null;
}

function validIpOrCidr6(s) {
	return type(s) == 'string' && index(s, ':') >= 0 && match(s, /^[0-9a-fA-F:]+(\/[0-9]+)?$/) != null;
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
if (cmd == 'prepare' && length(ARGV) == 3) {
	cmdPrepare(ARGV[1], ARGV[2]);
} else if (cmd == 'inspect' && length(ARGV) == 2) {
	cmdInspect(ARGV[1]);
} else if (cmd == 'build-cn-nft' && length(ARGV) == 3) {
	cmdBuildCnNft(ARGV[1], ARGV[2]);
} else {
	fail('Usage: config-helper.uc <prepare src dst | inspect src | build-cn-nft src dst>');
}
