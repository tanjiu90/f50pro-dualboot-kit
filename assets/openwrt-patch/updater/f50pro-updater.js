'use strict';
'require view';
'require rpc';
'require ui';
'require poll';

function textEl(tag, attrs, s) {
	var el = attrs ? E(tag, attrs) : E(tag);
	el.textContent = String(s == null ? '' : s);
	return el;
}

var callStatus = rpc.declare({
	object: 'f50pro-updater',
	method: 'status'
});

var callCheck = rpc.declare({
	object: 'f50pro-updater',
	method: 'check'
});

var callSetConfig = rpc.declare({
	object: 'f50pro-updater',
	method: 'set_config',
	params: ['auto_check', 'interval_hours', 'mirror_prefix']
});

var callApply = rpc.declare({
	object: 'f50pro-updater',
	method: 'apply',
	params: ['pack']
});

var callApplyUpload = rpc.declare({
	object: 'f50pro-updater',
	method: 'apply_upload',
	params: ['pack']
});

var callRollback = rpc.declare({
	object: 'f50pro-updater',
	method: 'rollback',
	params: ['backup']
});

var MIRRORS = [
	['直连 GitHub（有代理或直连环境推荐）', ''],
	['国内加速镜像 1（ghfast.top）', 'https://ghfast.top/'],
	['国内加速镜像 2（gh-proxy.com）', 'https://gh-proxy.com/']
];

var CSS = [
	'.f50u-wrap { max-width: 920px; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }',
	'.f50u-card { background: var(--surface, var(--background-alt, #fff)); border: 1px solid var(--hairline, var(--border, #e5e7eb)); border-radius: 16px; padding: 16px; }',
	'.f50u-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 12px; }',
	'.f50u-title { margin: 0; font-size: 16px; font-weight: 600; }',
	'.f50u-sub { font-size: 13px; color: var(--text-muted, #6b7280); margin: 4px 0 0; }',
	'.f50u-badge { display: inline-flex; align-items: center; padding: 4px 12px; border-radius: 999px; font-size: 12px; font-weight: 600; }',
	'.f50u-badge.ok { background: color-mix(in srgb, var(--success, #16a34a) 15%, transparent); color: var(--success, #15803d); }',
	'.f50u-badge.info { background: color-mix(in srgb, var(--brand, var(--primary, #2563eb)) 15%, transparent); color: var(--brand, var(--primary, #2563eb)); }',
	'.f50u-alert { padding: 14px 16px; border-radius: 14px; background: color-mix(in srgb, var(--brand, var(--primary, #2563eb)) 10%, transparent); border: 1px solid color-mix(in srgb, var(--brand, var(--primary, #2563eb)) 35%, transparent); }',
	'.f50u-row { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-top: 10px; }',
	'.f50u-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }',
	'.f50u-field { display: flex; flex-direction: column; gap: 6px; }',
	'.f50u-label { font-size: 12px; font-weight: 500; color: var(--text-muted, #6b7280); }',
	'.f50u-input, .f50u-select { width: 100%; box-sizing: border-box; min-height: 36px; padding: 6px 10px; border-radius: 10px; border: 1px solid var(--hairline, var(--border, #d1d5db)); background: var(--surface, transparent); color: inherit; font-size: 13px; }',
	'.f50u-btn { min-height: 36px; padding: 7px 14px; border-radius: 10px; border: 1px solid var(--hairline, var(--border, #d1d5db)); background: var(--surface, transparent); color: inherit; font-size: 13px; font-weight: 500; cursor: pointer; display: inline-flex; align-items: center; justify-content: center; gap: 6px; }',
	'.f50u-btn.primary { background: var(--brand, var(--primary, #2563eb)); border-color: var(--brand, var(--primary, #2563eb)); color: #fff; }',
	'.f50u-btn.danger { color: var(--danger, #dc2626); border-color: color-mix(in srgb, var(--danger, #dc2626) 45%, transparent); }',
	'.f50u-btn:disabled { opacity: 0.55; cursor: not-allowed; }',
	'.f50u-item { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; padding: 12px; border: 1px solid var(--hairline, var(--border, #e5e7eb)); border-radius: 12px; margin-top: 8px; }',
	'.f50u-log { background: rgba(15, 23, 42, 0.06); padding: 10px 12px; border-radius: 10px; font-size: 12px; white-space: pre-wrap; margin-top: 10px; line-height: 1.5; }',
	'@media (max-width: 640px) { .f50u-grid { grid-template-columns: 1fr; } }'
].join('\n');

return view.extend({
	load: function() {
		return callStatus().catch(function() { return null; });
	},

	render: function(initial) {
		var self = this;
		var wrap = E('div', { 'class': 'f50u-wrap' });
		wrap.appendChild(E('style', {}, CSS));

		this.bannerBox = E('div', { 'style': 'display:none;' });
		wrap.appendChild(this.bannerBox);

		var topCard = E('div', { 'class': 'f50u-card' });
		this.verBadge = E('span', { 'class': 'f50u-badge ok' }, '--');
		this.checkMeta = E('p', { 'class': 'f50u-sub' }, '正在读取版本状态…');
		this.checkBtn = E('button', {
			'class': 'f50u-btn primary',
			'click': ui.createHandlerFn(this, 'doCheck')
		}, '立即检查更新');
		topCard.appendChild(E('div', { 'class': 'f50u-head' }, [
			E('div', {}, [
				E('h3', { 'class': 'f50u-title' }, 'F50 Pro OpenWrt 在线补丁更新'),
				this.checkMeta
			]),
			this.verBadge
		]));
		topCard.appendChild(E('div', { 'class': 'f50u-row' }, [
			this.checkBtn,
			E('span', { 'class': 'f50u-sub' }, '仅增量替换定制脚本与界面文件，绝不修改原厂分区及 Wi-Fi / 密码 / OpenClash 配置')
		]));
		wrap.appendChild(topCard);

		var cfgCard = E('div', { 'class': 'f50u-card' });
		cfgCard.appendChild(E('div', { 'class': 'f50u-head' }, [
			E('div', {}, [
				E('h3', { 'class': 'f50u-title' }, '自动检查与下载通道设置'),
				E('p', { 'class': 'f50u-sub' }, '支持开机后定期自动检测 GitHub 新版本补丁，仅弹出提醒，不会擅自覆盖系统')
			])
		]));
		this.autoChk = E('input', { 'type': 'checkbox' });
		this.intervalSel = E('select', { 'class': 'f50u-select' }, [
			E('option', { 'value': '6' }, '每 6 小时检查一次'),
			E('option', { 'value': '12' }, '每 12 小时检查一次（推荐）'),
			E('option', { 'value': '24' }, '每 24 小时检查一次')
		]);
		this.mirrorSel = E('select', { 'class': 'f50u-select' },
			MIRRORS.map(function(m) { return E('option', { 'value': m[1] }, m[0]); }).concat([
				E('option', { 'value': '__custom__' }, '自定义 HTTPS 镜像前缀')
			])
		);
		this.customMirror = E('input', {
			'class': 'f50u-input',
			'placeholder': 'https://your-mirror.example/'
		});
		this.mirrorSel.addEventListener('change', function() {
			self.customMirror.disabled = (self.mirrorSel.value !== '__custom__');
		});
		cfgCard.appendChild(E('div', { 'class': 'f50u-row' }, [
			E('label', { 'style': 'display:flex;align-items:center;gap:8px;cursor:pointer;' }, [
				this.autoChk,
				E('span', {}, '启用后台自动检查更新（发现新补丁后在本页顶部显示新版本提醒）')
			])
		]));
		cfgCard.appendChild(E('div', { 'class': 'f50u-grid', 'style': 'margin-top:10px;' }, [
			E('div', { 'class': 'f50u-field' }, [
				E('span', { 'class': 'f50u-label' }, '自动检查频率'),
				this.intervalSel
			]),
			E('div', { 'class': 'f50u-field' }, [
				E('span', { 'class': 'f50u-label' }, 'GitHub 拉取线路'),
				this.mirrorSel
			]),
			E('div', { 'class': 'f50u-field', 'style': 'grid-column:1/-1;' }, [
				E('span', { 'class': 'f50u-label' }, '自定义 HTTPS 镜像地址'),
				this.customMirror
			])
		]));
		cfgCard.appendChild(E('div', { 'class': 'f50u-row' }, [
			E('button', {
				'class': 'f50u-btn',
				'click': ui.createHandlerFn(this, 'doSaveConfig')
			}, '保存更新设置')
		]));
		wrap.appendChild(cfgCard);

		var offlineCard = E('div', { 'class': 'f50u-card' });
		offlineCard.appendChild(E('div', { 'class': 'f50u-head' }, [
			E('div', {}, [
				E('h3', { 'class': 'f50u-title' }, '离线补丁导入与版本回滚'),
				E('p', { 'class': 'f50u-sub' }, '可手动上传 f50pro-openwrt-patch-*.tar.gz 本地应用，或一键回退到更新前备份')
			])
		]));
		this.uploadBtn = E('button', {
			'class': 'f50u-btn',
			'click': ui.createHandlerFn(this, 'doUploadPatch')
		}, '上传并应用离线补丁 (.tar.gz)…');
		this.rollbackList = E('div', {});
		offlineCard.appendChild(E('div', { 'class': 'f50u-row' }, [this.uploadBtn]));
		offlineCard.appendChild(this.rollbackList);
		wrap.appendChild(offlineCard);

		this._root = wrap;
		this._jobTimerActive = false;
		if (initial && initial.ok) {
			this.paint(initial);
		}
		poll.add(function() {
			return callStatus().then(function(st) {
				if (st && st.ok) self.paint(st);
			}).catch(function() {});
		}, 4);
		return wrap;
	},

	paint: function(st) {
		var self = this;
		var ver = st.version || {};
		var cfg = st.config || {};
		var rem = st.remote || null;
		var recent = (st && st.recent_jobs && typeof st.recent_jobs === 'object') ? st.recent_jobs : {};
		var rawJob = st.job || null;
		var job = (rawJob && rawJob.job_id && recent[rawJob.job_id] && !recent[rawJob.job_id].running) ? recent[rawJob.job_id] : rawJob;
		var curVer = ver.core_version || '--';
		this.verBadge.textContent = '当前核心版本：' + curVer;

		if (rem && rem.ok) {
			this.checkMeta.textContent = '上次检查：' + (rem.checked_at || '--') + ' · 远端最新：' + (rem.latest_version || curVer) + ' · 校验渠道：' + (rem.trust_channel || '--');
		} else if (rem && rem.error) {
			this.checkMeta.textContent = '上次检查失败（' + (rem.checked_at || '--') + '）：' + rem.error;
		} else {
			this.checkMeta.textContent = '尚未执行远端检查，可点击下方「立即检查更新」获取最新补丁信息。';
		}

		if (!this._cfgInitialized) {
			this._cfgInitialized = true;
			this.autoChk.checked = (cfg.auto_check !== false);
			var iv = String(cfg.check_interval_hours || 12);
			this.intervalSel.value = (iv === '6' || iv === '12' || iv === '24') ? iv : '12';
			var mp = cfg.mirror_prefix || '';
			var matched = MIRRORS.some(function(m) { return m[1] === mp; });
			if (matched) {
				this.mirrorSel.value = mp;
				this.customMirror.value = '';
				this.customMirror.disabled = true;
			} else {
				this.mirrorSel.value = '__custom__';
				this.customMirror.value = mp;
				this.customMirror.disabled = false;
			}
		}

		this.bannerBox.innerHTML = '';
		if (job && job.running) {
			this.bannerBox.style.display = '';
			this.bannerBox.appendChild(E('div', { 'class': 'f50u-alert' }, [
				textEl('strong', {}, '正在后台下载、校验并应用补丁（' + (job.pack || 'core') + '）…'),
				textEl('p', { 'class': 'f50u-sub' }, '请勿关闭电源，完成后此处会自动提示结果。')
			]));
		} else if (rem && rem.ok && rem.update_available && rem.latest_version && rem.latest_version !== curVer) {
			this.bannerBox.style.display = '';
			var applyBtn = textEl('button', {
				'class': 'f50u-btn primary',
				'click': ui.createHandlerFn(this, 'doApplyOnline', 'core')
			}, '一键下载并应用核心补丁 (' + rem.latest_version + ')');
			var alertEl = E('div', { 'class': 'f50u-alert' }, [
				E('div', { 'class': 'f50u-head', 'style': 'margin-bottom:6px;' }, [
					textEl('strong', {}, '🔔 发现新版本补丁：' + rem.latest_version + '（当前：' + curVer + '）'),
					E('span', { 'class': 'f50u-badge info' }, '热更新可安装')
				]),
				rem.changelog ? textEl('div', { 'class': 'f50u-log' }, rem.changelog) : '',
				E('div', { 'class': 'f50u-row' }, [applyBtn])
			]);
			this.bannerBox.appendChild(alertEl);
		} else {
			this.bannerBox.style.display = 'none';
		}

		if (this._activeJobId) {
			var curMatch = (job && job.job_id === this._activeJobId) ? job : null;
			var histMatch = recent[this._activeJobId] || null;
			var tracked = (curMatch && !curMatch.running) ? curMatch : ((histMatch && !histMatch.running) ? histMatch : (curMatch || histMatch));
			if (tracked && !tracked.running) {
				var finOp = this._activeJobOp || tracked.op || '';
				this._activeJobId = null;
				this._activeJobOp = null;
				if (finOp === 'check') {
					this.checkBtn.disabled = false;
					this.checkBtn.textContent = '立即检查更新';
					if (tracked.ok && tracked.result) {
						if (tracked.result.update_available) {
							ui.addNotification(null, textEl('p', null, '发现新版本补丁：' + tracked.result.latest_version + '，可在本页一键应用。'), 'info');
						} else {
							ui.addNotification(null, textEl('p', null, '当前核心补丁已是最新版本（' + (tracked.result.current_version || '--') + '）。'), 'info');
						}
					} else {
						ui.addNotification(null, textEl('p', null, '检查更新失败：' + (tracked.error || '无法连接 GitHub')), 'warning');
					}
				} else if (finOp === 'rollback') {
					if (tracked.ok && tracked.result) {
						ui.addNotification(null, textEl('p', null, '已回滚到备份 ' + (tracked.result.restored_backup || '') + '，正在刷新状态。'), 'info');
					} else {
						ui.addNotification(null, textEl('p', null, '回滚失败：' + (tracked.error || '未知错误')), 'danger');
					}
				} else {
					if (tracked.ok) {
						ui.addNotification(null, textEl('p', null, '补丁已成功应用并刷新服务！'), 'info');
					} else {
						ui.addNotification(null, textEl('p', null, '补丁更新失败：' + (tracked.error || '未知错误')), 'danger');
					}
				}
			} else if (!tracked && (!job || !job.running)) {
				if (this._activeJobOp === 'check') {
					this.checkBtn.disabled = false;
					this.checkBtn.textContent = '立即检查更新';
				}
				this._activeJobId = null;
				this._activeJobOp = null;
			}
		}
		if (!this._activeJobId && job && job.running && job.job_id) {
			this._activeJobId = job.job_id;
			this._activeJobOp = job.op || '';
		}

		this.rollbackList.innerHTML = '';
		var baks = (Array.isArray(st.backups) ? st.backups : []).filter(function(b) {
			return b && (!b.pack || b.pack === 'core');
		});
		if (baks.length === 0) {
			this.rollbackList.appendChild(E('p', { 'class': 'f50u-sub', 'style': 'margin-top:8px;' }, '暂无历史补丁备份记录（首次更新后会自动生成回滚点）。'));
		} else {
			baks.forEach(function(b) {
				self.rollbackList.appendChild(E('div', { 'class': 'f50u-item' }, [
					textEl('span', { 'style': 'font-size:13px;' }, b.name + ' (' + Math.round((b.size || 0) / 1024) + ' KB)'),
					E('button', {
						'class': 'f50u-btn danger',
						'click': ui.createHandlerFn(self, 'doRollback', b.name, b.pack || 'core')
					}, '回滚到此备份')
				]));
			});
		}
	},

	doCheck: function() {
		var self = this;
		this.checkBtn.disabled = true;
		this.checkBtn.textContent = '正在检查…';
		return callCheck().then(function(r) {
			if (!r || !r.ok) {
				self.checkBtn.disabled = false;
				self.checkBtn.textContent = '立即检查更新';
				ui.addNotification(null, E('p', '启动检查失败：' + (r && r.error || '无法启动任务')), 'warning');
				return;
			}
			self._activeJobId = r.job_id || null;
			self._activeJobOp = 'check';
			return callStatus().then(function(st) { if (st && st.ok) self.paint(st); });
		}).catch(function(e) {
			self.checkBtn.disabled = false;
			self.checkBtn.textContent = '立即检查更新';
			ui.addNotification(null, E('p', '检查更新异常：' + (e && e.message || e)), 'danger');
		});
	},

	doSaveConfig: function() {
		var self = this;
		var mp = (this.mirrorSel.value === '__custom__') ? (this.customMirror.value || '').trim() : this.mirrorSel.value;
		if (mp && !/^https:\/\//.test(mp)) {
			ui.addNotification(null, E('p', '自定义镜像地址必须以 https:// 开头'), 'warning');
			return;
		}
		return callSetConfig(this.autoChk.checked, Number(this.intervalSel.value || 12), mp).then(function(r) {
			if (!r || !r.ok) {
				ui.addNotification(null, E('p', '保存设置失败：' + (r && r.error || '未知错误')), 'danger');
				return;
			}
			ui.addNotification(null, E('p', '补丁检查设置已保存。'), 'info');
			return callStatus().then(function(st) { if (st && st.ok) self.paint(st); });
		});
	},

	doApplyOnline: function(pack) {
		var self = this;
		var targetPack = pack || 'core';
		if (targetPack !== 'core') {
			ui.addNotification(null, E('p', '可选扩展包更新暂未启用，仅允许更新核心补丁 (core)。'), 'warning');
			return;
		}
		return callApply('core').then(function(r) {
			if (!r || !r.ok) {
				ui.addNotification(null, E('p', '启动更新失败：' + (r && r.error || '未知错误')), 'danger');
				return;
			}
			self._activeJobId = r.job_id || null;
			self._activeJobOp = 'apply';
			ui.addNotification(null, E('p', '已在后台启动下载与验签应用，完成后将自动提示。'), 'info');
			return callStatus().then(function(st) { if (st && st.ok) self.paint(st); });
		});
	},

	doUploadPatch: function() {
		var self = this;
		return ui.uploadFile('/etc/f50pro-updater/inbox/upload.tar.gz', null).then(function() {
			return callApplyUpload('core');
		}).then(function(r) {
			if (!r || !r.ok) {
				ui.addNotification(null, E('p', '启动离线补丁任务失败：' + (r && r.error || '校验未通过')), 'danger');
				return;
			}
			self._activeJobId = r.job_id || null;
			self._activeJobOp = 'apply-upload';
			ui.addNotification(null, E('p', '已提交离线签名补丁包，后台正在核验 usign 签名与白名单…'), 'info');
			return callStatus().then(function(st) { if (st && st.ok) self.paint(st); });
		}).catch(function(e) {
			if (e && e.message && e.message.indexOf('cancelled') === -1) {
				ui.addNotification(null, E('p', '上传或提交失败：' + e.message), 'danger');
			}
		});
	},

	doRollback: function(backupName, pack) {
		var self = this;
		if (pack && pack !== 'core') {
			ui.addNotification(null, E('p', '可选扩展包更新暂未启用，仅允许回滚核心补丁 (core)。'), 'warning');
			return;
		}
		if (!window.confirm('确认要将脚本与界面文件回滚到备份 ' + backupName + ' 吗？（不会影响原厂安卓与个人网络配置）')) {
			return;
		}
		return callRollback(backupName).then(function(r) {
			if (!r || !r.ok) {
				ui.addNotification(null, E('p', '启动回滚失败：' + (r && r.error || '未知错误')), 'danger');
				return;
			}
			self._activeJobId = r.job_id || null;
			self._activeJobOp = 'rollback';
			ui.addNotification(null, E('p', '已在后台执行受控回滚，稍候自动提示结果。'), 'info');
			return callStatus().then(function(st) { if (st && st.ok) self.paint(st); });
		});
	}
});
