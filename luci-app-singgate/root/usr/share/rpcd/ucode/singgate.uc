'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';

const bus = connect();
const core = '/usr/bin/sing-box';
const init = '/etc/init.d/singgate';
const directory = '/etc/singgate';
const config = directory + '/config.json';
const cnCache = directory + '/cn.nft';
const cnBundled = '/usr/share/singgate/cn.nft';
const template = '/usr/share/singgate/config.default.json';
const maxSize = 48 * 1024;
let saving = false;

function failure(message, detail) {
	return { ok: false, message, detail };
}

// RPC requests arrive through the LuCI session ACL. Require the root login
// before exposing configuration secrets or invoking the core as root.
function rootOnly(handler) {
	return function(request) {
		const denied = failure('This operation requires an OpenWrt root administrator session.');
		const sid = request.args.ubus_rpc_session;

		if (type(sid) != 'string' || !match(sid, /^[0-9a-f]{32}$/))
			return denied;

		return bus?.defer('session', 'get', {
			ubus_rpc_session: sid,
			keys: [ 'username' ]
		}, (code, result) => {
			if (code != 0 || result?.values?.username != 'root')
				request.reply(denied);
			else
				handler(request.args, result => request.reply(result));
		}) ?? denied;
	};
}

function exec(command, params, done) {
	if (!bus.defer('file', 'exec', { command, params }, (code, result) => done(code == 0 ? result : null)))
		done(null);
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

function validateConfig(source, runtime, done) {
	exec('/bin/sh', [
		'-c', '. /etc/init.d/singgate; check_runtime_config "$1" "$2"',
		'singgate-config', source, runtime
	], result => {
		if (!result)
			return done(failure('Could not run sing-box validation, or validation timed out.'));

		if (result.code != 0) {
			const log = substr((result.stderr ?? '') + (result.stdout ?? ''), 0, 4096);
			const error = failure('sing-box configuration validation failed.', replace(log, /\x1b\[[0-9;]*m/g, ''));
			error.invalid = true;
			return done(error);
		}

		done(null);
	});
}

function status(_, reply) {
	if (!bus.defer('service', 'list', { name: 'singgate' }, (code, state) => {
		if (code != 0)
			return reply(failure('Could not read procd service status.'));

		const instance = state?.singgate?.instances?.main;
		const cnStat = fs.stat(cnCache);
		const uci = cursor();
		reply({
			ok: true,
			running: !!instance?.running,
			pid: instance?.running ? instance.pid : null,
			registered: state?.singgate != null,
			enabled: uci.get('singgate', 'config', 'enabled') == '1',
			panel_enabled: uci.get('singgate', 'config', 'panel_enabled') == '1',
			installed: fs.access(core, 'x'),
			configured: !!fs.stat(config)?.size,
			cn_cached: !!cnStat?.size,
			cn_mtime: cnStat?.size ? cnStat.mtime : null,
			cn_bundled_date: readBundledCnDate()
		});
	}))
		reply(failure('Could not read procd service status.'));
}

function version(_, reply) {
	if (!fs.access(core, 'x'))
		return reply({ ok: true, version: '' });

	exec(core, [ 'version' ], result => {
		reply(result?.code == 0
			? { ok: true, version: trim(result.stdout ?? '') }
			: failure('Could not read sing-box version.'));
	});
}

function readConfig(args, reply) {
	const saved = !args.defaults && fs.stat(config) != null;
	const content = fs.readfile(saved ? config : template, maxSize + 1);

	if (content == null)
		return reply(failure('Could not read the configuration file.'));
	if (length(content) > maxSize)
		return reply(failure('The configuration file exceeds the 48 KiB web editor limit.'));

	reply({ ok: true, content, saved });
}

function validateInput(args, reply, save) {
	const content = args.content;
	if (saving)
		return reply(failure('Another configuration check is already in progress. Please try again shortly.'));
	if (type(content) != 'string' || !length(trim(content)) || index(content, chr(0)) >= 0)
		return reply(failure('Enter valid JSON text.'));
	if (length(content) > maxSize)
		return reply(failure('The configuration file exceeds the 48 KiB web editor limit.'));
	if (!fs.access(core, 'x'))
		return reply(failure('sing-box core was not found.'));

	if (!fs.stat(directory) && !fs.mkdir(directory, 0o700) && !fs.stat(directory))
		return reply(failure('Could not create the configuration directory.'));

	const temporary = fs.popen('/bin/mktemp -d /etc/singgate/.stage.XXXXXX');
	if (!temporary)
		return reply(failure('Could not create a temporary directory.'));

	const staging = trim(temporary.read('line') ?? '');
	if (temporary.close() != 0 || !length(staging))
		return reply(failure('Could not create a temporary directory.'));

	const candidate = staging + '/config.json';
	const runtime = staging + '/runtime.json';
	const finish = result => {
		fs.unlink(runtime);
		fs.unlink(candidate);
		fs.rmdir(staging);
		saving = false;
		reply(result);
	};

	if (fs.writefile(candidate, content) != length(content) || !fs.chmod(candidate, 0o600))
		return finish(failure('Could not write the temporary configuration file.'));

	saving = true;
	validateConfig(candidate, runtime, error => {
		if (error)
			return finish(error);

		if (save && !fs.rename(candidate, config))
			return finish(failure('Could not save the configuration file.'));

		finish(save ? { ok: true, content } : { ok: true });
	});
}

function connectionCheck(args, reply) {
	const urls = {
		baidu: 'https://www.baidu.com',
		google: 'https://www.google.com/generate_204'
	};
	const url = urls[args.site];
	if (!url)
		return reply(failure('Invalid test target.'));

	const fetchBin = fs.access('/bin/uclient-fetch', 'x') ? '/bin/uclient-fetch' : '/usr/bin/uclient-fetch';
	const started = clock(true);
	exec(fetchBin, [ '-q', '-T', '5', '-O', '/dev/null', url ], result => {
		const finished = clock(true);
		const ms = int(((finished[0] - started[0]) * 1000) + ((finished[1] - started[1]) / 1000000));
		reply({ ok: true, result: result?.code == 0, ms: ms >= 0 ? ms : 0 });
	});
}

function updateCn(_, reply) {
	exec(init, [ 'update_cn' ], result => {
		if (result?.code != 0)
			return reply(failure('Could not update the mainland China IP list.', trim(result?.stderr ?? '')));
		reply({ ok: true, unchanged: trim(result.stdout ?? '') == 'unchanged' });
	});
}

function serviceAction(args, reply) {
	const action = args.action;
	if (index([ 'start', 'stop', 'restart', 'enable', 'disable', 'clear_log', 'clear_core_log' ], action) < 0)
		return reply(failure('Invalid service action.'));

	const run = () => exec(init, [ action ], result => {
		const detail = trim((result?.stderr ?? '') + (result?.stdout ?? ''));
		reply(result?.code == 0 ? { ok: true } : failure('Service action failed.', substr(detail, 0, 4096)));
	});
	if (action != 'start' && action != 'restart')
		return run();
	if (!fs.access(core, 'x'))
		return reply(failure('sing-box core was not found.'));
	if (!fs.stat(config)?.size)
		return reply(failure('Save a JSON configuration on the Config page first.'));

	run();
}

return {
	singgate: {
		status: { call: rootOnly(status) },
		version: { call: rootOnly(version) },
		connection_check: { args: { site: '' }, call: rootOnly(connectionCheck) },
		update_cn: { call: rootOnly(updateCn) },
		read_config: { args: { defaults: false }, call: rootOnly(readConfig) },
		check_config: { args: { content: '' }, call: rootOnly((args, reply) => validateInput(args, reply, false)) },
		save_config: { args: { content: '' }, call: rootOnly((args, reply) => validateInput(args, reply, true)) },
		service_action: { args: { action: '' }, call: rootOnly(serviceAction) }
	}
};
