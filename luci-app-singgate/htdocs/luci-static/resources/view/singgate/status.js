// Copyright (C) 2026 COFFEELB
// SPDX-License-Identifier: GPL-3.0-only

'use strict';
'require dom';
'require fs';
'require poll';
'require rpc';
'require ui';
'require view';

const POLL_INTERVAL = 5;
const SINGGATE_LOG_FILE = '/var/log/singgate/singgate.log';
const CORE_LOG_FILE = '/var/log/singgate/sing-box.log';
const LOG_CONTROL_RE = /\x1b\[[0-9;]*m|[\x00-\x08\x0b-\x1f\x7f]/g;

const checkConn = rpc.declare({
	object: 'singgate',
	method: 'connection_check',
	params: [ 'site' ],
	reject: true
});
const serviceAction = rpc.declare({
	object: 'singgate',
	method: 'service_action',
	params: [ 'action' ],
	reject: true
});
const getStatus = rpc.declare({
	object: 'singgate',
	method: 'status',
	reject: true
});
const setLogLevel = rpc.declare({
	object: 'singgate',
	method: 'set_log_level',
	params: [ 'level' ],
	reject: true
});

const STATUS_CSS = `
.singgate-conn-bar {
	display: flex;
	flex-wrap: wrap;
	align-items: center;
	gap: 10px 26px;
	padding: 10px 14px 1rem;
}
.singgate-conn-item {
	display: inline-flex;
	align-items: center;
	gap: 8px;
}
.singgate-conn-status {
	display: inline-block;
	padding: 2px 10px;
	border-radius: 999px;
	font-size: 12px;
	font-weight: 600;
	vertical-align: middle;
}
.singgate-conn-status.success { color: #15803d; background: rgba(22, 163, 74, .12); }
.singgate-conn-status.danger { color: #b91c1c; background: rgba(220, 38, 38, .12); }
.singgate-conn-status.muted { color: #6b7280; background: rgba(107, 114, 128, .12); }
html[data-darkmode="true"] .singgate-conn-status.success { color: #4ade80; background: rgba(74, 222, 128, .15); }
html[data-darkmode="true"] .singgate-conn-status.danger { color: #f87171; background: rgba(248, 113, 113, .15); }
html[data-darkmode="true"] .singgate-conn-status.muted { color: #9ca3af; background: rgba(156, 163, 175, .15); }
.singgate-log-header,
.singgate-log-toolbar {
	display: flex;
	align-items: center;
	flex-wrap: wrap;
	gap: 8px;
}
.singgate-log-toolbar {
	font-size: 1rem;
	font-weight: normal;
}
.singgate-log-level-label {
	font-size: 12px;
	color: #6b7280;
}
html[data-darkmode="true"] .singgate-log-level-label {
	color: #9ca3af;
}
.singgate-log-error:empty {
	display: none;
}
.singgate-log-view {
	width: 100%;
	margin: 0;
	padding: 12px 14px;
	min-height: 44px;
	max-height: 280px;
	overflow: auto;
	border: none;
	border-radius: 6px;
	box-shadow: none;
	box-sizing: border-box;
	background: #f5f5f5;
	color: #404040;
	font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "PingFang SC", "Microsoft YaHei", sans-serif;
	font-size: 13px;
	line-height: 1.55;
	white-space: pre;
	word-break: normal;
}
html[data-darkmode="true"] .singgate-log-view {
	background: rgba(255, 255, 255, .06);
	color: #d1d5db;
}
`;

async function readLogFile(path) {
	try {
		const text = await fs.read_direct(path, 'text');
		return text.replace(LOG_CONTROL_RE, '').trimEnd();
	}
	catch (error) {
		if (error.name === 'NotFoundError')
			return '';

		throw error;
	}
}

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load() {
		return L.resolveDefault(getStatus(), null);
	},

	render(statusRes) {
		let savedLevel = statusRes?.ok && statusRes.log_level ? statusRes.log_level : 'warn';

		const createLogPanel = (meta, extraActions, showRefreshHint = false) => {
			let pending = null;
			const errorEl = E('p', { 'class': 'singgate-log-error', 'role': 'status' });
			const logEl = E('pre', { 'class': 'singgate-log-view' });

			const renderText = (text, forceBottom) => {
				const nextText = text || _('No log entries yet.');
				if (!forceBottom && logEl.textContent === nextText)
					return;

				const atBottom = forceBottom || (logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight < 20);
				logEl.textContent = nextText;
				if (atBottom)
					logEl.scrollTop = logEl.scrollHeight;
			};

			const sync = (forceBottom = false) => {
				if (pending && !forceBottom)
					return pending;

				const request = readLogFile(meta.file).then(text => {
					if (pending === request) {
						dom.content(errorEl, '');
						renderText(text, forceBottom);
					}
				}).catch(error => {
					if (pending === request) {
						const message = _('Unable to read the log.');
						logEl.textContent = '';
						dom.content(errorEl, error.message ? message + ' ' + error.message : message);
					}
				}).finally(() => {
					if (pending === request)
						pending = null;
				});
				pending = request;
				return request;
			};

			const clearBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button',
				'click': ui.createHandlerFn(this, async () => {
					try {
						const res = await serviceAction(meta.clearAction);
						if (!res?.ok)
							throw new Error([ res?.message ? _(res.message) : _('Service action failed.'), res?.detail ].filter(Boolean).join('\n'));
						await sync(true);
					}
					catch (e) {
						ui.addNotification(null, E('p', e.message), 'danger');
					}
				})
			}, _('Clear log'));

			const actions = [ ...(extraActions || []), clearBtn ];

			return {
				sync,
				el: E('div', { 'class': 'cbi-section' }, [
					E('h3', { 'class': 'singgate-log-header' }, [
						meta.label,
						E('span', { 'class': 'singgate-log-toolbar' }, actions)
					]),
					E('div', { 'class': 'cbi-section-node', 'style': 'padding: 1em' }, [
						errorEl,
						logEl,
						showRefreshHint ? E('div', { 'style': 'margin-top: 6px; text-align: right' },
							E('small', {}, _('Refresh every %d seconds.').format(POLL_INTERVAL))) : ''
					])
				])
			};
		};

		const levelSelect = E('select', {
			'class': 'cbi-input-select',
			'style': 'width:auto; min-width:90px',
			'aria-label': _('Log level'),
			'change': async () => {
				const nextLevel = levelSelect.value;
				levelSelect.disabled = true;
				try {
					const res = await setLogLevel(nextLevel);
					if (!res?.ok)
						throw new Error([ res?.message ? _(res.message) : _('Unable to update log level.'), res?.detail ].filter(Boolean).join('\n'));
					savedLevel = res.level || nextLevel;
					if (res.restarted) {
						await syncLogs(true);
						ui.addNotification(null, E('p', _('Log level updated and SingGate restarted.')), 'info');
					} else {
						ui.addNotification(null, E('p', _('Log level updated.')), 'info');
					}
				}
				catch (e) {
					levelSelect.value = savedLevel;
					ui.addNotification(null, E('p', e.message), 'danger');
				}
				finally {
					levelSelect.disabled = false;
				}
			}
		}, [ 'error', 'warn', 'info', 'debug' ].map(lv => E('option', {
			'value': lv,
			'selected': lv === savedLevel ? 'selected' : null
		}, lv)));

		const singgatePanel = createLogPanel({
			label: _('SingGate log'),
			file: SINGGATE_LOG_FILE,
			clearAction: 'clear_log'
		});

		const singboxPanel = createLogPanel({
			label: _('sing-box log'),
			file: CORE_LOG_FILE,
			clearAction: 'clear_core_log'
		}, [
			E('span', { 'class': 'singgate-log-level-label' }, _('Log level')),
			levelSelect
		], true);

		const syncLogs = (forceBottom = false) => Promise.all([
			singgatePanel.sync(forceBottom),
			singboxPanel.sync(forceBottom)
		]);

		const connItem = (label, site) => {
			const statusEl = E('span', { 'class': 'singgate-conn-status muted' }, _('unchecked'));
			const btn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-action',
				'click': ui.createHandlerFn(this, async () => {
					btn.disabled = true;
					statusEl.className = 'singgate-conn-status muted';
					dom.content(statusEl, _('Checking...'));
					try {
						const res = await checkConn(site);
						if (!res?.ok)
							throw new Error(res?.message ? _(res.message) : _('failed'));
						statusEl.className = 'singgate-conn-status ' + (res.result ? 'success' : 'danger');
						dom.content(statusEl, res.result ? _('passed') : _('failed'));
					}
					catch (e) {
						statusEl.className = 'singgate-conn-status danger';
						dom.content(statusEl, _('failed'));
					}
					finally {
						btn.disabled = false;
					}
				})
			}, _('Check', 'Connection check'));

			return E('div', { 'class': 'singgate-conn-item' }, [
				E('span', {}, label),
				btn,
				statusEl
			]);
		};

		window.setTimeout(() => syncLogs(true), 0);
		poll.add(() => document.hidden ? Promise.resolve() : syncLogs(), POLL_INTERVAL);

		return E('div', { 'class': 'cbi-map' }, [
			E('style', [ STATUS_CSS ]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', _('Connectivity')),
				E('div', { 'class': 'cbi-section-node singgate-conn-bar' }, [
					connItem(_('Baidu'), 'baidu'),
					connItem(_('Google'), 'google')
				])
			]),
			singgatePanel.el,
			singboxPanel.el
		]);
	}
});
