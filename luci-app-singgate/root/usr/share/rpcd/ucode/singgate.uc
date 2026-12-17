'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';

const bus = connect();
const core = '/usr/bin/sing-box';
const helper = '/usr/share/singgate/config-helper.uc';
const init = '/etc/init.d/singgate';
const directory = '/etc/singgate';
const config = directory + '/config.json';
const directList = directory + '/direct.txt';
const proxyList = directory + '/proxy.txt';
const cnCache = directory + '/cn.nft';
const cnBundled = '/usr/share/singgate/cn.nft';
const template = '/usr/share/singgate/config.default.json';
const maxSize = 48 * 1024;
let saving = false;

function failure(message, detail) {
	return { ok: false, message, detail };
}

function exec(command, params, done) {
	return bus.defer('file', 'exec', { command, params }, (code, result) => done(code == 0 ? result : null));
}

function readBundledCnDate() {
	const head = fs.readfile(cnBundled, 512);
	if (head == null)
		return null;
	for (let line in split(head, '\n')) {
		const m = match(line, /^#[ \t]*updated:[ \t]*([0-9]{4}-[0-9]{2}-[0-9]{2})/);
		if (m)
			return m[1];
	}
	return null;
}

function formatValidationError(result) {
	const log = substr((result.stderr ?? '') + (result.stdout ?? ''), 0, 4096);
	const error = failure('sing-box configuration validation failed.', replace(log, /\x1b\[[0-9;]*m/g, ''));
	error.invalid = true;
	return error;
}

function validateConfig(source, runtime, opts, done) {
	const params = [ helper, 'prepare' ];
	if (opts?.skeleton)
		push(params, '--skeleton');
	if (opts?.override) {
		push(params, '--override');
		push(params, opts.override);
	}
	push(params, source, runtime);

	return exec('/usr/bin/ucode', params, prep => {
		if (!prep)
			return done(failure('Could not run sing-box validation, or validation timed out.'));
		if (prep.code != 0)
			return done(formatValidationError(prep));

		if (!exec(core, [ 'check', '--disable-color', '-D', directory, '-c', runtime ], result => {
			if (!result)
				return done(failure('Could not run sing-box validation, or validation timed out.'));
			if (result.code != 0)
				return done(formatValidationError(result));

			done(null);
		}))
			done(failure('Could not run sing-box validation, or validation timed out.'));
	});
}

function status(request) {
	return bus.defer('service', 'list', { name: 'singgate' }, (code, state) => {
		if (code != 0)
			return request.reply(failure('Could not read procd service status.'));

		const instance = state?.singgate?.instances?.main;
		const cnStat = fs.stat(cnCache);
		const uci = cursor();
		const activeNode = uci.get('singgate', 'config', 'active_node') ?? 'disabled';
		const enabled = activeNode != '' && activeNode != 'disabled';
		const logLevel = uci.get('singgate', 'config', 'log_level');
		request.reply({
			ok: true,
			running: !!instance?.running,
			pid: instance?.running ? instance.pid : null,
			enabled,
			active_node: activeNode,
			log_level: index([ 'error', 'warn', 'info', 'debug' ], logLevel) >= 0 ? logLevel : 'warn',
			panel_enabled: uci.get('singgate', 'config', 'panel_enabled') == '1',
			installed: fs.access(core, 'x'),
			configured: enabled && uci.get('singgate', activeNode) == 'node',
			cn_cached: !!cnStat?.size,
			cn_mtime: cnStat?.size ? cnStat.mtime : null,
			cn_bundled_date: readBundledCnDate()
		});
	}) ?? failure('Could not read procd service status.');
}

function version(request) {
	if (!fs.access(core, 'x'))
		return { ok: true, version: '' };

	return exec(core, [ 'version' ], result => {
		request.reply(result?.code == 0
			? { ok: true, version: trim(result.stdout ?? '') }
			: failure('Could not read sing-box version.'));
	}) ?? failure('Could not read sing-box version.');
}

function readConfig(request) {
	const saved = !request.args.defaults && fs.stat(config) != null;
	const content = fs.readfile(saved ? config : template, maxSize + 1);

	if (content == null)
		return failure('Could not read the configuration file.');
	if (length(content) > maxSize)
		return failure('The configuration file exceeds the 48 KiB web editor limit.');

	return { ok: true, content, saved };
}

function mkStaging(pattern, files, unlock) {
	const p = fs.popen('/bin/mktemp -d ' + pattern);
	const dir = p ? trim(p.read('line') ?? '') : '';
	if (!p || p.close() != 0 || !length(dir))
		return null;
	return {
		dir,
		cleanup: result => {
			for (let f in files) fs.unlink(dir + '/' + f);
			fs.rmdir(dir);
			if (unlock) saving = false;
			return result;
		}
	};
}

function validateInput(request, save) {
	const content = request.args.content;
	if (saving)
		return failure('Another configuration check is already in progress. Please try again shortly.');
	if (type(content) != 'string' || !length(trim(content)) || index(content, chr(0)) >= 0)
		return failure('Enter valid JSON text.');
	if (length(content) > maxSize)
		return failure('The configuration file exceeds the 48 KiB web editor limit.');
	if (!fs.access(core, 'x'))
		return failure('sing-box core was not found.');

	if (!fs.stat(directory) && !fs.mkdir(directory, 0o700) && !fs.stat(directory))
		return failure('Could not create the configuration directory.');

	const st = mkStaging('/etc/singgate/.stage.XXXXXX', [ 'runtime.json', 'config.json' ], true);
	if (!st)
		return failure('Could not create a temporary directory.');

	const candidate = st.dir + '/config.json';
	const runtime = st.dir + '/runtime.json';
	if (fs.writefile(candidate, content) != length(content) || !fs.chmod(candidate, 0o600))
		return st.cleanup(failure('Could not write the temporary configuration file.'));

	saving = true;
	const deferred = validateConfig(candidate, runtime, { skeleton: true }, error => {
		if (error)
			return request.reply(st.cleanup(error));

		if (save && !fs.rename(candidate, config))
			return request.reply(st.cleanup(failure('Could not save the configuration file.')));

		request.reply(st.cleanup(save ? { ok: true, content } : { ok: true }));
	});
	return deferred ?? st.cleanup(failure('Could not run sing-box validation, or validation timed out.'));
}

function checkNodes(request) {
	const payload = request.args.payload;
	if (saving)
		return failure('Another configuration check is already in progress. Please try again shortly.');
	if (type(payload) != 'string' || !length(trim(payload)) || index(payload, chr(0)) >= 0)
		return failure('Invalid validation payload.');
	if (length(payload) > maxSize * 4)
		return failure('Validation payload exceeds size limit.');
	if (!fs.access(core, 'x'))
		return failure('sing-box core was not found.');

	let parsed;
	try {
		parsed = json(payload);
	} catch (e) {
		return failure('Invalid validation payload.');
	}
	if (type(parsed) != 'object')
		return failure('Invalid validation payload.');

	const source = fs.stat(config)?.size ? config : template;
	if (!fs.stat(source)?.size)
		return failure('Could not read the configuration file.');

	const st = mkStaging('/tmp/.singgate-check.XXXXXX', [ 'runtime.json', 'override.json' ], true);
	if (!st)
		return failure('Could not create a temporary directory.');

	const overridePath = st.dir + '/override.json';
	const runtime = st.dir + '/runtime.json';
	if (fs.writefile(overridePath, payload) != length(payload) || !fs.chmod(overridePath, 0o600))
		return st.cleanup(failure('Could not write the temporary configuration file.'));

	saving = true;
	const deferred = validateConfig(source, runtime, { override: overridePath }, error => {
		if (error)
			return request.reply(st.cleanup(error));
		request.reply(st.cleanup({ ok: true }));
	});
	return deferred ?? st.cleanup(failure('Could not run sing-box validation, or validation timed out.'));
}

function setLogLevel(request) {
	const level = lc(trim('' + (request.args.level ?? '')));
	if (index([ 'error', 'warn', 'info', 'debug' ], level) < 0)
		return failure('Invalid log level.');

	const uci = cursor();
	uci.load('singgate');
	uci.set('singgate', 'config', 'log_level', level);
	if (!uci.commit('singgate'))
		return failure('Could not save log level.');

	return bus.defer('service', 'list', { name: 'singgate' }, (code, state) => {
		const running = code == 0 && !!state?.singgate?.instances?.main?.running;
		if (!running)
			return request.reply({ ok: true, level, restarted: false });

		if (!exec(init, [ 'restart' ], result => {
			const detail = trim((result?.stderr ?? '') + (result?.stdout ?? ''));
			request.reply(result?.code == 0
				? { ok: true, level, restarted: true }
				: failure('Log level saved, but service restart failed.', substr(detail, 0, 4096)));
		}))
			request.reply(failure('Log level saved, but service restart failed.'));
	}) ?? { ok: true, level, restarted: false };
}

function connectionCheck(request) {
	const urls = {
		baidu: 'https://www.baidu.com',
		google: 'https://www.google.com/generate_204'
	};
	const url = urls[request.args.site];
	if (!url)
		return failure('Invalid test target.');

	const fetchBin = fs.access('/bin/uclient-fetch', 'x') ? '/bin/uclient-fetch' : '/usr/bin/uclient-fetch';
	const started = clock(true);
	return exec(fetchBin, [ '-q', '-T', '5', '-O', '/dev/null', url ], result => {
		const finished = clock(true);
		const ms = int(((finished[0] - started[0]) * 1000) + ((finished[1] - started[1]) / 1000000));
		request.reply({ ok: true, result: result?.code == 0, ms: ms >= 0 ? ms : 0 });
	}) ?? failure('Could not run connectivity check.');
}

function updateCn(request) {
	return exec(init, [ 'update_cn' ], result => {
		if (result?.code != 0)
			return request.reply(failure('Could not update the mainland China IP list.', trim(result?.stderr ?? '')));
		request.reply({ ok: true, unchanged: trim(result.stdout ?? '') == 'unchanged' });
	}) ?? failure('Could not update the mainland China IP list.');
}

function serviceAction(request) {
	const action = request.args.action;
	if (index([ 'start', 'stop', 'restart', 'enable', 'disable', 'clear_log', 'clear_core_log' ], action) < 0)
		return failure('Invalid service action.');

	if (action == 'start' || action == 'restart') {
		if (!fs.access(core, 'x'))
			return failure('sing-box core was not found.');
		const uci = cursor();
		const activeNode = uci.get('singgate', 'config', 'active_node') ?? 'disabled';
		if (!activeNode || activeNode == 'disabled' || uci.get('singgate', activeNode) != 'node')
			return failure('Select an active proxy node on the Proxy settings page first.');
	}

	return exec(init, [ action ], result => {
		const detail = trim((result?.stderr ?? '') + (result?.stdout ?? ''));
		request.reply(result?.code == 0 ? { ok: true } : failure('Service action failed.', substr(detail, 0, 4096)));
	}) ?? failure('Service action failed.');
}

function hasDnsmasqNftset() {
	const bin = fs.access('/usr/sbin/dnsmasq', 'x') ? '/usr/sbin/dnsmasq' : 'dnsmasq';
	const p = fs.popen(bin + ' -v 2>/dev/null');
	if (!p)
		return false;
	const out = p.read('all') ?? '';
	p.close();
	return match(out, /(^|[ \t\r\n])nftset([ \t\r\n]|$)/) != null;
}

function readDomains() {
	const direct = fs.readfile(directList, maxSize + 1) ?? '';
	const proxy = fs.readfile(proxyList, maxSize + 1) ?? '';
	if (length(direct) > maxSize || length(proxy) > maxSize)
		return failure('The domain list exceeds the 48 KiB web editor limit.');

	return { ok: true, direct, proxy, nftset: hasDnsmasqNftset() };
}

function saveDomains(request) {
	const direct = request.args.direct;
	const proxy = request.args.proxy;
	if (type(direct) != 'string' || type(proxy) != 'string' ||
	    index(direct, chr(0)) >= 0 || index(proxy, chr(0)) >= 0)
		return failure('Enter valid domain text.');
	if (length(direct) > maxSize || length(proxy) > maxSize)
		return failure('The domain list exceeds the 48 KiB web editor limit.');
	if (!fs.stat(directory) && !fs.mkdir(directory, 0o700) && !fs.stat(directory))
		return failure('Could not create the configuration directory.');

	const norm = s => {
		s = replace(s, /\r\n/g, '\n');
		return (length(s) && substr(s, -1) != '\n') ? s + '\n' : s;
	};
	const dText = norm(direct);
	const pText = norm(proxy);

	const st = mkStaging('/etc/singgate/.dom.XXXXXX', [ 'direct.txt', 'proxy.txt' ], false);
	if (!st)
		return failure('Could not create a temporary directory.');

	const tmpDirect = st.dir + '/direct.txt';
	const tmpProxy = st.dir + '/proxy.txt';
	if (fs.writefile(tmpDirect, dText) != length(dText) || !fs.chmod(tmpDirect, 0o600) ||
	    fs.writefile(tmpProxy, pText) != length(pText) || !fs.chmod(tmpProxy, 0o600))
		return st.cleanup(failure('Could not save domain rules.'));

	const deferred = exec('/usr/bin/ucode', [ helper, 'validate-domains', tmpDirect, tmpProxy ], res => {
		if (!res)
			return request.reply(st.cleanup(failure('Could not validate domain rules.')));
		if (res.code != 0)
			return request.reply(st.cleanup(formatValidationError(res)));
		if (!fs.rename(tmpDirect, directList) || !fs.rename(tmpProxy, proxyList))
			return request.reply(st.cleanup(failure('Could not save domain rules.')));
		request.reply(st.cleanup({ ok: true }));
	});
	return deferred ?? st.cleanup(failure('Could not validate domain rules.'));
}

return {
	singgate: {
		status: { call: status },
		version: { call: version },
		connection_check: { args: { site: '' }, call: connectionCheck },
		update_cn: { call: updateCn },
		read_config: { args: { defaults: false }, call: readConfig },
		check_config: { args: { content: '' }, call: request => validateInput(request, false) },
		save_config: { args: { content: '' }, call: request => validateInput(request, true) },
		check_nodes: { args: { payload: '' }, call: checkNodes },
		set_log_level: { args: { level: '' }, call: setLogLevel },
		read_domains: { call: readDomains },
		save_domains: { args: { direct: '', proxy: '' }, call: saveDomains },
		service_action: { args: { action: '' }, call: serviceAction }
	}
};
