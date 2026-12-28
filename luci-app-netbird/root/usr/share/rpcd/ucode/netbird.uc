// SPDX-License-Identifier: Apache-2.0

import * as binary_fs from 'fs';
//
// Canonical runtime path: /usr/share/rpcd/ucode/netbird.uc
// Repo canonical source:  root/usr/share/rpcd/ucode/netbird.uc
//
// netbird.uc — rpcd 入口对象（注册 luci.netbird，31 methods = 13 read + 18 write）
// ACL 合约源：root/usr/share/rpcd/acl.d/luci-app-netbird.json
// 方法名必须与 ACL 一字不差（双向 diff 是 CI 闸门）。
//
// 读方法实装范围（6 read）：
//   - get_status / get_settings / get_package_versions：任何态 ok:true
//   - list_peers / list_networks / list_exit_nodes：非 running 返 err+code；running 返 data
//   - get_logs：友好化（非 running 也 ok:true + 空 lines + state + note）
//
// 设置应用无独立 apply RPC（曾有 apply_settings，已删）：走标准 Save&Apply
// （form.Map → UCI commit → procd reload trigger，见 init.d/netbird-settings）。
// 已实装：do_up / do_down / do_reconnect / do_login / do_logout（认证 5 方法）；
// 已实装：do_enable_and_start + setup_firewall_zone/forwarding（zone 直接绑定 netbird 设备，不建 network 接口）。
//
// 硬约束：所有 read 方法禁直读 config.json 文件；一律 CLI / ubus / logread / opkg 透传。
//
// module-compat：rpcd-mod-ucode 加载本文件，期望返回 { 'luci.netbird': { ... methods } }。
// ucode 2025.07.18 不支持 export 关键字；6 个 lib 文件经 loadfile()() 加载，
// 路径走 NBLIB env override（默认 /usr/share/rpcd/ucode/lib）。
// shebang 与 'use strict' 在 module 模式下都不允许，已删除。

import { popen, access, open, unlink, lsdir, stat, mkdir } from 'fs';
import * as uci from 'uci';

const _LIB = getenv('NBLIB') || '/usr/share/rpcd/ucode/lib';
const _NB_JOURNAL = '/usr/share/netbird/bin/.transaction';
let _shell    = loadfile(_LIB + '/shell.uc')();
let _fw_policy = loadfile(_LIB + '/management.uc')();
let _asu      = loadfile(_LIB + '/asu.uc')();
let _paths    = loadfile(_LIB + '/paths.uc')();
let _envelope = loadfile(_LIB + '/envelope.uc')();
let _sanitize = loadfile(_LIB + '/sanitize.uc')();
let _state    = loadfile(_LIB + '/state.uc')();
let _cli      = loadfile(_LIB + '/netbird_cli.uc')();

let shell_quote          = _shell.shell_quote;
let _to                  = _shell.with_timeout;
let resolve_netbird_bin  = _paths.resolve_netbird_bin;
let ok                   = _envelope.ok;
let err                  = _envelope.err;
let CODE                 = _envelope.CODE;
let sanitize_settings    = _sanitize.sanitize_settings;
let probe_state          = _state.probe_state;
let probe_iface_backend  = _state.probe_iface_backend;
let fetch_status_json    = _cli.fetch_status_json;
let get_opkg_versions    = _cli.get_opkg_versions;
let probe_running_via_ubus = _cli.probe_running_via_ubus;
let classify_status_text = _cli.classify_status_text;

// ============================================================================
// _safe(fn) — 异常网
// ============================================================================
// rpcd 层不抛异常：方法体内任何未预期异常经此包装转为 internal_error 信封。
// 业务失败（已知 code）应在方法体内显式 return err(CODE.*, ...)，不抛异常。
function _safe(fn) {
    return function(req) {
        try { return fn(req); }
        catch (e) {
            let msg = (e != null && e.message != null) ? e.message : `${e}`;
            return err(CODE.INTERNAL_ERROR, msg);
        }
    };
}

// ============================================================================
function _client_action(fn) {
    return _safe(function(req) {
        let probe = probe_running_via_ubus();
        if (probe.error || probe.conflict ||
            (probe.running && probe.name != _paths.service_name(_paths.selected_path())))
            return err(CODE.CLI_ERROR, 'Cannot identify a single active NetBird service.');
        return fn(req);
    });
}

// _require_running — Task 2/3 公共态闸
// ============================================================================
// 先跑 probe_state()：非 running 直接构造 err 信封；
// running 态额外跑 fetch_status_json（仅 running 才跑 --json），
// 失败冒泡为 err 信封。返回 { _gate, _state, _json? }，调用方按 _gate 判分支。
function _require_running() {
    let st = probe_state();
    if (st.status != 'running') {
        let code_map = {
            'not_installed':    CODE.NOT_INSTALLED,
            'service_disabled': CODE.SERVICE_DISABLED,
            'service_stopped':  CODE.SERVICE_STOPPED,
            'needs_login':      CODE.NEEDS_LOGIN,
        };
        let c = code_map[st.status] || CODE.INTERNAL_ERROR;
        return { _gate: err(c, `not running: ${st.status}`), _state: st };
    }

    let js = fetch_status_json(st.bin_path);
    if (!js.ok) {
        // fetch_status_json 返纯 dict（非信封），转成 err 信封冒泡
        return { _gate: err(js.code || CODE.CLI_ERROR, js.message || 'status --json failed'), _state: st };
    }
    return { _gate: null, _state: st, _json: js.data };
}

// ============================================================================
// _run_init(action) — init.d 子进程包装（5s timeout + 白名单 assert）
// ============================================================================
// 严格白名单 action ∈ {enable, start, stop}（stop 仅本地身份清除用：删除
// config.json 前必须停 daemon，否则运行中的 daemon 持有旧身份继续重连；
// 若要 disable 须扩 _INIT_ACTIONS 并同步更新威胁模型）。
//
// 契约：
//   返回 { code:<exit>, stdout, stderr }
//   stderr 截断前 512 字节；exit 124 特判 → stderr = 'timeout after 5s'。
//
// 不变量（安全/性能）：
//   - action 非枚举 → die()：防 caller 注入 `'; rm -rf /` 等恶意 action
//   - /etc/init.d/netbird 字面命令；action 亦是字面常量，无需 shell_quote
//   - 5s timeout 前缀包装：共享 shell 模块实际探测能力，不可用则降级透传。
const _INIT_ACTIONS = { enable: true, start: true, stop: true };

function _run_init(action) {
    if ((action == 'enable' || action == 'start') && binary_fs.lstat(_NB_JOURNAL))
        return { code: 1, stderr: 'Resolve the interrupted NetBird switch before starting the service.' };
    // 白名单 assert（防 caller 注入恶意 action）
    if (!_INIT_ACTIONS[action])
        die(sprintf('_run_init: illegal action "%s" (not in whitelist enable/start/stop)', action));

    // 命令拼接：timeout 5 /etc/init.d/netbird <action>
    // 注：action 经白名单 assert 后是字面常量，命令字面安全；2>&1 合并便于截 stderr。
    let bin = resolve_netbird_bin();
    if (!bin)
        return { code: 1, stdout: '', stderr: 'Select a verified client first.' };
    let probe = probe_running_via_ubus();
    if (probe.error || probe.conflict || (probe.running && probe.name != _paths.service_name(bin)))
        return { code: 1, stdout: '', stderr: 'Conflicting NetBird services.' };
    if (probe.running && action == 'start')
        return { code: 0, stdout: '', stderr: '' };
    let base = 'env NB_ENABLE_MANAGED=1 /etc/init.d/' + _paths.service_name(bin) + ' ' + action + ' 2>&1';
    let cmd = _to(base);

    let fd = popen(cmd, 'r'); // shell-audit-ok: cmd 由 _INIT_ACTIONS 白名单 + 字面量拼接，action 经 die() 断言
    if (fd == null)
        return { code: -1, stdout: '', stderr: 'popen failed' };

    let buf = fd.read('all') || '';
    let rc = fd.close();
    let exit_code = (rc == null) ? -1 : rc;

    // stderr 截断 512B（防超长输出）；合并流下 stdout 与 stderr 共用 buf
    let msg = substr(buf, 0, 512);

    // timeout 124 特判 → 固定可读 stderr 文案，方便前端区分
    if (exit_code == 124)
        msg = 'timeout after 5s';

    return { code: exit_code, stdout: buf, stderr: msg };
}

// _ensure_helper_services() — 确保设置应用(netbird-settings)与自动重连(luci-netbird-watchdog)
// 两个辅助服务已启用并在运行。正常安装由包脚本启用;但有些预装固件的构建流程不执行包脚本,
// 这两个服务从未启用,设置的 Save&Apply 与自动重连都会静默失效,直到插件被更新一次。
// 在用户启用服务或发起连接时补齐;服务名为字面常量。
function _ensure_helper_services() {
    for (let svc in ['netbird-settings', 'luci-netbird-watchdog']) {
        let init = '/etc/init.d/' + svc;
        if (!access(init, 'x') || system(_to(init + ' enabled >/dev/null 2>&1')) == 0)
            continue;
        system(_to(init + ' enable >/dev/null 2>&1'));
        system(_to(init + ' start >/dev/null 2>&1'));
    }
}

// ============================================================================
// 认证辅助（do_up / do_down / do_login / do_logout）
// ============================================================================

// _valid_mgmt_url(s) → bool
// management_url 校验：必须 http(s):// 开头，host 非空，仅允许 URL 安全字符。
// 注意这是 sanitize 第一道防线；shell 注入第二道由 shell_quote 兜底（双保险）。
// 允许字符集：scheme + 字母数字 . - _ : / @ 与可选路径，禁止空白/引号/分号/反引号等。
function _valid_mgmt_url(s) {
    if (type(s) != 'string' || length(s) == 0)
        return false;
    return !!match(s, /^https?:\/\/[A-Za-z0-9._~:\/?#@!$&'()*+,;=%-]+$/);
}

// _resolve_mgmt_url(arg_url) → { ok:true, url:<string|null> } | { ok:false, message }
// 决定本次操作用哪个 management_url：
//   - 传了非空 arg_url：校验，非法返 ok:false；合法返该值（瞬时，调用方自行决定是否持久化）。
//   - arg_url 为空：回退 UCI netbird.settings.management_url（可能也是空 → null=不传 flag，用 daemon 现值）。
function _resolve_mgmt_url(arg_url) {
    if (arg_url != null && type(arg_url) == 'string' && length(arg_url) > 0) {
        if (!_valid_mgmt_url(arg_url))
            return { ok: false, message: 'Invalid management URL (expected http(s)://host[:port]).' };
        return { ok: true, url: arg_url };
    }
    // 回退 UCI 现值（非机密）
    let c = uci.cursor();
    let saved = c.get('netbird', 'settings', 'management_url');
    if (saved != null && length(saved) > 0)
        return { ok: true, url: saved };
    return { ok: true, url: null };
}

// _uci_commit(c, conf) → bool：提交游标里 conf 的改动。
// OpenWrt 22.03 自带的 ucode uci 模块（2022-12-02）在 commit()/save() 带配置名时直接返回
// EINVAL、什么也不写；23.05 起带名提交正常。22.03 上也不能退回不带参数的 commit()：游标里
// 加载过两个以上配置时它提交后会死循环，卡住整个 rpcd。所以带名提交失败时，用不带参数的
// save() 把改动写进默认暂存目录（/tmp/.uci，与 uci 命令共用），再由 uci 命令提交这一个配置。
// 本文件每次提交前，游标里只改了要提交的那一个配置（撤销流程先提交 firewall 再改 network），
// 不会把别的配置的改动一起暂存下来。
function _uci_commit(c, conf) {
    if (c.commit(conf) === true)
        return true;
    if (c.save() !== true)
        return false;
    return system('uci commit ' + shell_quote(conf) + ' >/dev/null 2>&1') == 0;
}

// _persist_mgmt_url(url) — 把 management_url 写入 UCI 并 commit（非机密）。
// 仅在 caller 显式传入合法 url 时调用；空值不写（避免清空已有值）。
function _persist_mgmt_url(url) {
    if (url == null || length(url) == 0)
        return;
    let c = uci.cursor();
    // settings section 由 uci-defaults 保证存在；防御性 set type。
    if (c.get('netbird', 'settings') == null)
        c.set('netbird', 'settings', 'netbird');
    c.set('netbird', 'settings', 'management_url', url);
    _uci_commit(c, 'netbird');
}

// _norm_mgmt_url(u) → 管理 URL 归一化（仅比较用）：小写、去尾斜杠、无端口时补 scheme
// 默认端口（https→443 / http→80），使「带/不带默认端口」两种写法等值。非常规形态
// （带路径等）在小写、去尾斜杠后原样返回，比较退化为字符串相等，不会误判分叉。
function _norm_mgmt_url(u) {
    let s = lc(trim(u));
    while (length(s) > 1 && substr(s, length(s) - 1) == '/')
        s = substr(s, 0, length(s) - 1);
    let m = match(s, /^(https?):\/\/([^\/:]+)$/);
    if (m != null)
        return m[1] + '://' + m[2] + ':' + ((m[1] == 'https') ? '443' : '80');
    return s;
}

// _daemon_mgmt_url(bin) → daemon 当前持有的 management URL | null（status 非 JSON 态、
// daemon 未运行、字段缺失）。status --json 的 management.url 是 daemon 当前配置的实时
// 投影：status 请求处理时都会以持有配置刷新该字段，断连时不清空，故连不上管理端的
// 故障态下依然可读。
function _daemon_mgmt_url(bin) {
    let js = fetch_status_json(bin);
    if (!js.ok || js.data == null || js.data.management == null)
        return null;
    let u = js.data.management.url;
    return (type(u) == 'string' && length(u) > 0) ? u : null;
}

// ============================================================================
// 改动 2：管理 URL 展示来源 + Setup Key 打码 hint
// ============================================================================

// _mask_setup_key(key) → 打码串 | ''（OPNsense 风格：保留前 6 字符 + 其余补 '*' 到原长）。
//
// 安全说明（关键，写进代码以记录设计意图）：
//   安全基线：完整 setup_key 绝不入 UCI/backup/sysupgrade。本函数产出的 hint 是
//   一次性、已被 netbird up 消费掉的 key 的部分前缀（仅 6 字符可见，其余打码）。
//   setup_key 是 UUID（122bit 熵）；泄露前 6 个 hex 字符约暴露 24bit，且对应的 key 已
//   被消费（一次性，连接成功后管理端不再接受同 key 重注册）→ 不可利用。故 hint 非机密，
//   可存 UCI 供「上次使用」展示。绝不存原始 key、绝不回传原始 key。
function _mask_setup_key(key) {
    if (type(key) != 'string' || length(key) == 0)
        return '';
    let n = length(key);
    let keep = n < 6 ? n : 6;   // 短于 6 字符则全保留（理论上不会发生，UUID 恒 36 字符）
    let masked = substr(key, 0, keep);
    for (let i = keep; i < n; i++)
        masked += '*';
    return masked;
}

// _persist_setup_key_hint(key) — 把 setup_key 的打码 hint 写入 UCI 并 commit。
// 仅在认证成功后调用；只存打码串，原始 key 不入 UCI（安全基线）。空 key 不写。
function _persist_setup_key_hint(key) {
    let hint = _mask_setup_key(key);
    if (length(hint) == 0)
        return;
    let c = uci.cursor();
    if (c.get('netbird', 'settings') == null)
        c.set('netbird', 'settings', 'netbird');
    c.set('netbird', 'settings', 'setup_key_hint', hint);
    _uci_commit(c, 'netbird');
}

// _persist_runtime_error(message) / _clear_runtime_error()
// runtime.last_error 只存脱敏后的最后一次认证/连接失败原因，供认证页刷新后仍可见。
function _persist_runtime_error(message) {
    let msg = (type(message) == 'string') ? trim(message) : '';
    if (length(msg) > 300)
        msg = substr(msg, 0, 300);
    let c = uci.cursor();
    if (c.get('netbird', 'runtime') == null)
        c.set('netbird', 'runtime', 'state');
    c.set('netbird', 'runtime', 'last_error', msg);
    _uci_commit(c, 'netbird');
}

function _clear_runtime_error() {
    _persist_runtime_error('');
}

// _set_desired_connected(bool)
// 用户意图:1=保持连接(允许 watchdog 自动恢复网络类断线),0=用户显式断开/认证 fatal。
function _set_desired_connected(want) {
    let c = uci.cursor();
    if (c.get('netbird', 'runtime') == null)
        c.set('netbird', 'runtime', 'state');
    c.set('netbird', 'runtime', 'desired_connected', want ? '1' : '0');
    _uci_commit(c, 'netbird');
}

// _mark_service_enabled() — 把 UCI service_enabled 置 '1' 并 commit（已是 '1' 则免写）。
// 用于 do_enable_and_start 成功后：用户从「认证」页点「启用并启动」也算把「设置」页主开关
// 打开，须同步 UCI，否则设置页「启用」复选框仍读到旧 '0' 显示未勾选（与实际服务态脱节）。
// 注：只写 UCI、不发 procd config.change 事件 → 不触发二次 apply（仅修正显示，无 down→up 抖动）。
function _mark_service_enabled() {
    let c = uci.cursor();
    if (c.get('netbird', 'settings') == null)
        c.set('netbird', 'settings', 'netbird');
    if (c.get('netbird', 'settings', 'service_enabled') == '1')
        return;
    c.set('netbird', 'settings', 'service_enabled', '1');
    _uci_commit(c, 'netbird');
}

// _netbird_init_paths() → { config, state_dir }：解析 /etc/init.d/netbird（netbird 包自带）
// 传给 daemon 的 NB_CONFIG / NB_STATE_DIR，未声明的项为 null。
// 不同包的声明不同：OpenWrt opkg 包传 NB_CONFIG=/etc/netbird/config.json；
// apk 包传 NB_STATE_DIR=/root/.config/netbird；有的固件两项都不传（daemon 用上游默认）。
function _netbird_init_paths() {
    let r = { config: null, state_dir: null };
    if (_paths.service_name(_paths.selected_path()) == 'netbird-managed') {
        if (access('/etc/netbird/config.json', 'f') ||
            (!access('/usr/bin/apk', 'x') && !access('/root/.config/netbird', 'f')))
            r.config = '/etc/netbird/config.json';
        else
            r.state_dir = '/root/.config/netbird';
        return r;
    }
    let f = open('/etc/init.d/netbird', 'r');
    if (f) {
        let txt = f.read('all');
        f.close();
        let m = match(txt, /NB_CONFIG="([^"]+)"/);
        if (m) r.config = m[1];
        m = match(txt, /NB_STATE_DIR="([^"]+)"/);
        if (m) r.state_dir = m[1];
    }
    return r;
}

// _read_json_file(path) → 解析后的值|null：读失败、空文件或不是合法 JSON 都返回 null。
function _read_json_file(path) {
    let f = open(path, 'r');
    if (f == null)
        return null;
    let raw = f.read('all') || '';
    f.close();
    if (length(raw) == 0)
        return null;
    try {
        return json(raw);
    } catch (e) {
        return null;
    }
}

// _mgmt_url_from_config() → string|''：从 daemon 的配置文件只读重建管理 URL。
//
// 文件顶部「read 方法禁直读 config.json」的例外：daemon 不在运行或未登录时没有 CLI 能给出
// 已保存的管理地址，这里只读、绝不写，且仅用于 UCI 无值时「展示」预填管理 URL。
// 配置里的 ManagementURL 是对象 {Scheme, Host, ...}（0.83 仍如此）；URL = Scheme + "://" + Host。
//
// 只看 default profile：本插件的连接和登录都不带 --profile，操作的始终是 default profile。
// 不读 active_profile.json：命令行另建的 profile 在二进制换成 0.74 以前的版本后仍留在磁盘上，
// 而旧 daemon 只认 NB_CONFIG，按 active profile 找会预填一个 daemon 并不使用的管理地址。
// 候选按优先级取第一个存在的文件（读失败/解析失败静默返 ''）：
//   1. init 声明的 NB_CONFIG（daemon 的 --config 只作用于 default profile）；
//   2. <state_dir>/default.json（0.74+ 的 default profile；state_dir = NB_STATE_DIR，未声明时
//      为上游默认 /var/lib/netbird）；
//   3. /var/lib/netbird/default.json（无 env 裸启的 0.74+）；
//   4. 0.74 以前的两个旧路径：/etc/netbird/config.json（-c 旧默认）、/var/lib/netbird/config.json。
function _mgmt_url_from_config() {
    let init = _netbird_init_paths();
    let state_dir = init.state_dir || '/var/lib/netbird';
    let candidates = [];
    if (init.config)
        push(candidates, init.config);
    push(candidates,
        state_dir + '/default.json',
        '/var/lib/netbird/default.json',
        '/etc/netbird/config.json',
        '/var/lib/netbird/config.json');
    let path = null;
    for (let p in candidates) {
        if (access(p, 'f')) { path = p; break; }
    }
    if (path == null)
        return '';
    let js = _read_json_file(path);
    let mu = (js != null && type(js) == 'object') ? js.ManagementURL : null;
    if (mu != null && type(mu) == 'object' &&
        type(mu.Scheme) == 'string' && length(mu.Scheme) > 0 &&
        type(mu.Host) == 'string' && length(mu.Host) > 0)
        return mu.Scheme + '://' + mu.Host;
    return '';  // 前端回退 placeholder
}

// _wipe_local_identity() → int：删除的本地身份文件数；-1 = 存在但删除失败。
// 身份配置路径因包与 netbird 版本而异：
//   - OpenWrt opkg 包 init 传 NB_CONFIG=/etc/netbird/config.json；
//   - 上游 Linux 默认 /var/lib/netbird/config.json；
//   - netbird 0.74+ profile 布局把身份放 NB_STATE_DIR/<profile>.json
//     （含 active_profile.json，apk 包 init 传 NB_STATE_DIR=/root/.config/netbird）。
//   - init 不传 NB_STATE_DIR 时（22.03/23.05 软件源包的 init 什么 env 都不传，换成官方
//     0.74+ 二进制后即如此），daemon 用上游默认状态目录 /var/lib/netbird，身份在其中的
//     default.json；只传 NB_CONFIG 也一样，它只改 default profile 的文件路径，
//     active_profile.json、state.json 仍写在 /var/lib/netbird。
// 优先解析 init 脚本实际声明的路径，再叠加已知默认路径兜底；全部幂等（不存在即跳过）。
// 删除范围：上面的固定文件、init 声明的 NB_CONFIG，以及状态目录顶层的 *.json（不进子目录，
// 命令行另建的 profile 在子目录里）。状态目录是 /root/.config/netbird 加上 init 声明的
// NB_STATE_DIR；init 没声明 NB_STATE_DIR（含没有 init 脚本）时改为加上 /var/lib/netbird。
// 声明了 NB_STATE_DIR 时 daemon 不再使用 /var/lib/netbird，那里除固定的旧 config.json 外不删。
// 仅供 do_logout local_only 分支（用户二次确认后的显式销毁）调用；调用前必须已停 daemon。
function _wipe_local_identity() {
    let candidates = [ '/etc/netbird/config.json', '/var/lib/netbird/config.json' ];
    let state_dirs = [ '/root/.config/netbird' ];
    let init = _netbird_init_paths();
    if (init.config) push(candidates, init.config);
    push(state_dirs, init.state_dir || '/var/lib/netbird');
    for (let d in uniq(state_dirs)) {
        let entries = lsdir(d);
        if (entries)
            for (let e in entries)
                if (match(e, /\.json$/))
                    push(candidates, d + '/' + e);
    }
    let removed = 0;
    for (let p in uniq(candidates)) {
        if (!access(p, 'f'))
            continue;
        if (!unlink(p))
            return -1;
        removed++;
    }
    return removed;
}

// _resolve_display_mgmt_url() → string：展示用管理 URL（优先级 UCI → config.json → ''）。
function _resolve_display_mgmt_url() {
    let c = uci.cursor();
    let saved = c.get('netbird', 'settings', 'management_url');
    if (type(saved) == 'string' && length(saved) > 0)
        return saved;
    return _mgmt_url_from_config();
}

// _cli_has_flag(bin, verb, flag) → bool：该二进制的 `<verb> --help` 是否列出 flag。
// 旧版 netbird（软件源的 0.17 / 0.24）的 up/login 没有 --no-browser，带上即 unknown flag。
// 结果按「二进制实际文件的 mtime + 大小」缓存，切换来源或升级后自动重新探测。
let _cli_flag_cache = {};
function _cli_has_flag(bin, verb, flag) {
    let st = stat(bin);
    let key = sprintf('%s|%s|%s|%s|%s', bin, st ? st.mtime : '', st ? st.size : '', verb, flag);
    if (_cli_flag_cache[key] == null) {
        let fd = popen(_to(shell_quote(bin) + ' ' + verb + ' --help 2>&1'), 'r'); // shell-audit-ok: bin 经 shell_quote，verb 字面
        let help = (fd != null) ? (fd.read('all') || '') : '';
        if (fd != null)
            fd.close();
        _cli_flag_cache[key] = (index(help, ' ' + flag + ' ') >= 0 || index(help, ' ' + flag + '\n') >= 0);
    }
    return _cli_flag_cache[key];
}

// _build_auth_cmd(bin, verb, mgmt_url, key_file) → 拼好的命令字符串
// verb ∈ {'up','login'}。二进制支持时加 --no-browser（避免等 SSO 浏览器挂死；旧版无此 flag，
// headless 环境下省略效果相同）。
// 所有动态参数（bin / mgmt_url / key_file）经 shell_quote（防注入）。
// setup key 不进命令串：key_file 非空时，shell 从该文件读出 key、立即删文件，再以环境变量
// NB_SETUP_KEY 交给 netbird（见 _run_auth_cmd）。读取用 $(cat)：除末尾换行外原样保留
// key 内容，不经 shell 解释。整组放进 { } 并以 exec 结尾，_exec_auth_cmd 后台运行时 $! 就是
// netbird 本身；export 只发生在这个后台子 shell 里。
// 长命令不加 5s timeout（业务层自己轮询控时）；2>&1 合并便于回传错误。
function _build_auth_cmd(bin, verb, mgmt_url, key_file) {
    let cmd = shell_quote(bin) + ' ' + verb;
    if (_cli_has_flag(bin, verb, '--no-browser'))
        cmd += ' --no-browser';
    if (mgmt_url != null && length(mgmt_url) > 0)
        cmd += ' --management-url ' + shell_quote(mgmt_url);
    cmd += ' 2>&1';
    if (key_file != null) {
        let qf = shell_quote(key_file);
        cmd = '{ NB_SETUP_KEY=$(cat ' + qf + ') && rm -f ' + qf +
            ' && export NB_SETUP_KEY && exec ' + cmd + '; }';
    }
    return cmd;
}

// _apply_pending_settings() — 补应用「待应用」的 UCI 设置，来源两种：
//   - 未登录时保存的设置（netbird-settings reload 留下待应用标记）；
//   - 全新安装/注销后首次登录（_do_up 发现从未成功应用过设置时先落标记，见那里）。
// 后台执行、不阻塞本次 RPC；应用会 down→up，本次新建的连接随之短暂重连一次。
const _NB_SETTINGS_PENDING = '/etc/netbird-settings.pending';
// netbird-settings 记录的「上次成功应用的参数指纹」;身份被清除或需要强制重新应用时作废。
const _NB_SETTINGS_APPLIED = '/var/run/netbird-settings.applied';
function _mark_settings_pending() {
    let f = open(_NB_SETTINGS_PENDING, 'w');
    if (f != null)
        f.close();
}
function _apply_pending_settings() {
    if (!access(_NB_SETTINGS_PENDING, 'f'))
        return;
    unlink(_NB_SETTINGS_PENDING);
    unlink(_NB_SETTINGS_APPLIED);
    system('( /etc/init.d/netbird-settings reload ) </dev/null >/dev/null 2>&1 &');
}

// _cli_immediate_error(r) → { message, hint } | null：认证 CLI 自行返回（未被墙钟杀掉）且属于
// 轮询也无法改变的失败——参数用法错误、连不上本机 NetBird 服务——时给出原因；其余返回 null
// 交给原有的轮询与归因。hint 带 CLI 原话首行，便于定位版本差异。
// key_error（setup key 临时文件没写成，命令未执行）同样立即返回，轮询只会白等。
function _cli_immediate_error(r) {
    if (r.key_error)
        return { message: 'Could not pass the setup key to NetBird: writing a temporary file under /var/run failed. Free up memory, then try again.',
                 hint: null };
    let out = r.stdout || '';
    if (r.code == 0 || match(out, /netbird command timed out after/))
        return null;
    let first = '';
    for (let ln in split(out, '\n')) {
        ln = trim(ln);
        if (length(ln) > 0 && (match(ln, /^Error:/) || length(first) == 0))
            first = ln;
    }
    first = substr(first, 0, 200);
    if (match(out, /unknown (shorthand )?flag|unknown command|flag needs an argument|invalid argument/))
        return { message: 'The NetBird client rejected the command; it may be too old for this action.',
                 hint: 'NetBird: ' + first };
    if (match(out, /pass --profile/))
        return { message: 'NetBird could not determine the active profile. Restart the NetBird service, then try again.',
                 hint: 'NetBird: ' + first };
    if (match(out, /failed to connect to daemon|dial unix [^ ]*: connect: (no such file or directory|connection refused)/))
        return { message: 'The NetBird service is not running or not responding. Start it, then try again.',
                 hint: 'NetBird: ' + first };
    return null;
}

// _exec_long(cmd, max_bytes?) → { code, stdout }
// 长命令执行：popen 读全部输出，close 取退出码。仅供受控 wrapper 使用。
function _exec_long(cmd, max_bytes) {
    let fd = popen(cmd, 'r');
    if (fd == null)
        return { code: -1, stdout: 'popen failed' };
    let raw = fd.read('all') || '';
    if (max_bytes != null && length(raw) > max_bytes)
        raw = substr(raw, 0, max_bytes);
    let rc = fd.close();
    return { code: (rc == null ? -1 : rc), stdout: raw };
}

// _exec_auth_cmd(cmd, max_bytes?, secs?) → { code, stdout }
// 认证命令有界执行：NetBird 上游在无效 setup key 时可能 backoff 重试不返回，
// 这里用 shell 轮询杀掉 CLI 进程；随后业务层再读 daemon 日志归类并 netbird down。
// secs 缺省 25s（用户发起的认证需要足够窗口让 CLI/日志沉淀出可归因的错误）；
// 周期性重试的调用方（watchdog）可传更短墙钟——rpcd 对同一 ucode 脚本的并发调用
// 是串行的，本命令在跑时该对象的其余方法（状态页读取）全部排队，墙钟越长页面
// 阻塞越久；watchdog 天然有下一轮兜底，缩短单次尝试不损失恢复能力。
function _exec_auth_cmd(cmd, max_bytes, secs) {
    if (type(secs) != 'int' || secs <= 0)
        secs = 25;
    let wrapped = cmd + ' & __nbp=$!; __nbi=0; ' +
        'while [ $__nbi -lt ' + secs + ' ] && kill -0 $__nbp 2>/dev/null; do sleep 1; __nbi=$((__nbi+1)); done; ' +
        'if kill -0 $__nbp 2>/dev/null; then ' +
            'kill -TERM $__nbp 2>/dev/null; sleep 1; kill -KILL $__nbp 2>/dev/null; ' +
            'wait $__nbp 2>/dev/null; printf "\\nnetbird command timed out after ' + secs + 's\\n"; exit 124; ' +
        'fi; wait $__nbp; exit $?';
    return _exec_long(wrapped, max_bytes);
}

// setup key 经环境变量 NB_SETUP_KEY 交给 netbird（上游 up/login 都把 NB_<FLAG> 当作对应
// flag 读取，效果与 --setup-key 相同）。放在命令行里时，/proc/<pid>/cmdline 对所有本地用户
// 可读，netbird、包着它的 /bin/sh -c 在 CLI 运行期间（最长约 25 秒）都会暴露 key；进程的
// 环境变量只有进程属主能读。ucode 的 popen 不能单独给子进程设环境变量，故先写进 root 专属
// 临时文件（tmpfs 上的 0700 目录 + 以 0600 创建的文件），命令串里只出现文件路径。
const _NB_AUTH_KEY_DIR = '/var/run/luci-netbird';
const _NB_AUTH_KEY_FILE = _NB_AUTH_KEY_DIR + '/setup-key';

// _run_auth_cmd(bin, verb, mgmt_url, setup_key, max_bytes?, secs?) → { code, stdout, key_error? }
// 组装并有界执行认证命令（墙钟语义见 _exec_auth_cmd）。setup key 非空时经临时文件传入；
// shell 读到后立即删除，返回前无论成败再删一次（shell 没走到 rm 时兜底）。
// 临时文件写不完整（如 /tmp 所在 tmpfs 写满）时不执行命令，返回 key_error。
function _run_auth_cmd(bin, verb, mgmt_url, setup_key, max_bytes, secs) {
    let key_file = (setup_key != null && length(setup_key) > 0) ? _NB_AUTH_KEY_FILE : null;
    let cmd = _build_auth_cmd(bin, verb, mgmt_url, key_file);
    if (key_file != null) {
        mkdir(_NB_AUTH_KEY_DIR, 0700);
        let f = open(key_file, 'w', 0600);
        if (f != null) {
            f.write(setup_key);
            f.close();
        }
        let st = stat(key_file);
        if (f == null || st == null || st.size != length(setup_key)) {
            unlink(key_file);
            return { code: 1, stdout: '', key_error: true };
        }
    }
    let r = _exec_auth_cmd(cmd, max_bytes, secs); // shell-audit-ok: bin/url/路径均经 shell_quote，verb 字面，key 不进命令串
    if (key_file != null)
        unlink(key_file);
    return r;
}

// _poll_connected(bin, rounds?) → { connected:bool, json:<dict|null> }
// 同步轮询 status --json 直至 management.connected==true：缺省 6 轮（正常上限 ~10s,
// 5 次 sleep 2s）；极端下每轮 status 各带 5s timeout，最坏可达 ~40s（前端 do_up 的
// RPC timeout 须覆盖此区间）。轮间 system('sleep 2') 退避（sleep 可用）。
// rounds 可调：周期性重试的调用方（watchdog）用更少轮数缩短单次尝试的阻塞窗口
// （同脚本 RPC 串行，轮询期间状态页读取全部排队）；即便本轮漏判「刚好连上」，
// watchdog 下一轮状态巡检（30s 内）也会收敛，不损失恢复能力。
// 安全基线：exec 返回后必须同步轮询确认，不信任 up/login 退出码本身。
function _poll_connected(bin, rounds) {
    if (type(rounds) != 'int' || rounds <= 0)
        rounds = 6;
    let last_json = null;
    for (let i = 0; i < rounds; i++) {
        let js = fetch_status_json(bin);
        if (js.ok) {
            last_json = js.data;
            let mgmt = (js.data != null && js.data.management != null) ? js.data.management : {};
            if (mgmt.connected)
                return { connected: true, json: js.data };
        }
        // 最后一轮不必再 sleep
        if (i < rounds - 1)
            system('sleep 2');
    }
    return { connected: false, json: last_json };
}

// _exec_short_verb(bin, verb) → { code, stdout }
// 短认证命令（down / deregister）：5s timeout 包装（与 _run_init 同模式，BusyBox 无 timeout 降级）；
// verb 是字面常量（调用方传 'down'/'deregister'），bin 经 shell_quote。
// timeout 能力探测复用共享 shell 模块。
function _exec_short_verb(bin, verb) {
    let base = shell_quote(bin) + ' ' + verb + ' 2>&1';
    let cmd = _to(base);
    let fd = popen(cmd, 'r'); // shell-audit-ok: bin 经 shell_quote，verb 为字面常量
    if (fd == null)
        return { code: -1, stdout: 'popen failed' };
    let raw = fd.read('all') || '';
    let rc = fd.close();
    return { code: (rc == null ? -1 : rc), stdout: substr(raw, 0, 512) };
}

// ============================================================================
// exit node 选择（list_exit_nodes / select_exit_node 共用）
// ============================================================================
// exit node 在客户端 = 管理端下发的 0.0.0.0/0（及配对 ::/0）网络路由；
// `networks list/select/deselect` 是官方桌面/移动端同款机制（`routes` 为其别名，
// 子命令自 0.35 起存在，覆盖 OpenWrt 24.10 官方源的 0.59.x 及以上）。
// 选择状态 daemon 侧存 state.json（/var/lib 下,OpenWrt 上为 tmpfs、重启即丢），
// 故 LuCI 侧的选择另存 UCI 并在开机后由 watchdog 恢复（见 _persist_exit_node /
// restore_exit_node）；恢复前必经当前列表白名单校验，不会与管理端漂移。

// _exec_networks(bin, verb, ids, append) → { code, stdout, truncated }
// verb ∈ {'list','select','deselect'} 由调用方传字面常量；ids 逐个 shell_quote,
// 且以 ` -- ` 分隔（cobra 的 flag 终止符,实测可让 `-` 开头的 id 安全透传为位置参数）。
// append=true 时 select 加 -a：附加式选择。不带 -a 的 select 会清空用户已选的
// 全部其他网络路由（上游 CLI 语义是"替换整个选择集"），绝不能用于单节点切换。
// 5s timeout 与 _exec_short_verb 同模式；输出上限 1MiB,超限置 truncated（截断的
// 列表解析会误判 selected/丢条目,调用方必须报错而不是拿残缺结果继续）。
// 容量按资源数估算:`networks list` 输出随管理端下发的 network resources 增长
// （实测 ~97B/条,与 peer 数无关）,1MiB 约容 1 万条。fd.read('all') 本就全量
// 驻留内存,提高上限只多一次更长字符串的解析,无管道风险。
// 解析成本实测（x86 Celeron 3865U 1.8GHz,ucode 2025.07.18,合成列表）:
// 82KB→0.38s/峰值 RSS 2.9MB,满 1MiB→4.45s/峰值 RSS 19MB,随字节数线性（无二次
// 放大）;报告者 2218 条=215KB 的真实规模约 1s 量级。超限走 truncated 直接拒绝
// （0.04s,不进解析）,故上限本身仍是撑爆内存的兜底。
const _NETWORKS_OUT_MAX = 1048576;
function _exec_networks(bin, verb, ids, append) {
    let base = shell_quote(bin) + ' networks ' + verb;
    if (append)
        base += ' -a';
    if (length(ids || []) > 0) {
        base += ' --';
        for (let id in ids)
            base += ' ' + shell_quote(id);
    }
    base += ' 2>&1';
    let fd = popen(_to(base), 'r'); // shell-audit-ok: bin/ids 经 shell_quote，verb/-a/-- 为字面常量
    if (fd == null)
        return { code: -1, stdout: 'popen failed', truncated: false };
    let raw = fd.read('all') || '';
    let rc = fd.close();
    return {
        code: (rc == null ? -1 : rc),
        stdout: substr(raw, 0, _NETWORKS_OUT_MAX),
        truncated: length(raw) > _NETWORKS_OUT_MAX,
    };
}

// _parse_networks_list(text) → array<{id, range, selected}>
// 解析 `networks list` 纯文本输出（该命令无 --json）。条目形如：
//   - ID: <id>
//     Network: <range>          （域名路由是 Domains: 行，无 Network 行 → range 留 ''）
//     Status: Selected|Not Selected
// "No networks available." → []。未知行（Resolved IPs 等）跳过。
function _parse_networks_list(text) {
    let out = [];
    let cur = null;
    for (let line in split(text || '', '\n')) {
        let m = match(line, /^[ \t]*-[ \t]+ID:[ \t]*(.+)$/);
        if (m) {
            cur = { id: trim(m[1]), range: '', selected: false };
            push(out, cur);
            continue;
        }
        if (cur == null)
            continue;
        m = match(line, /^[ \t]+Network:[ \t]*(.+)$/);
        if (m) {
            cur.range = trim(m[1]);
            continue;
        }
        m = match(line, /^[ \t]+Status:[ \t]*(.+)$/);
        if (m)
            cur.selected = (trim(m[1]) == 'Selected');
    }
    return out;
}

// _is_exit_range(range) — 0.0.0.0/0 或 ::/0 即 exit node；v4/v6 合并条目
// （"0.0.0.0/0, ::/0"）用子串匹配同样命中。域名路由 range 为 '' 不命中。
function _is_exit_range(range) {
    return index(range, '0.0.0.0/0') >= 0 || index(range, '::/0') >= 0;
}

// _collect_exit_nodes(bin) → { ok:true, exit_nodes } | { ok:false, message }
// list + 解析 + 过滤一步到位；exit_nodes 条目 { id, range, selected }。
// 排除 id 恰为 'all' 的条目:上游 CLI 把唯一参数 'all' 当"全选/全清"关键字
// （select 单参必为唯一参数;deselect 若只剩它一个会触发 DeselectAllRoutes,
// 连子网路由选择一并清空）,这类名字的路由无法经 CLI 单独操作,列出即误导。
// 截断的输出不解析:残缺条目会误判 selected 或整条丢失,宁可显式报错。
function _collect_exit_nodes(bin) {
    let r = _exec_networks(bin, 'list', null, false);
    if (r.code != 0)
        return { ok: false, message: trim(r.stdout) || 'netbird networks list failed' };
    if (r.truncated)
        return { ok: false, message: 'networks list output exceeds the size limit; too many networks to parse safely' };
    let nodes = [];
    for (let n in _parse_networks_list(r.stdout)) {
        if (_is_exit_range(n.range) && n.id != 'all')
            push(nodes, n);
    }
    return { ok: true, exit_nodes: nodes };
}

// _persist_exit_node(id) — 把 exit node 选择写入 UCI(id 空 = 清除)。
// daemon 自己的选择态在 state.json,而该文件路径在 /var/lib(OpenWrt 上 /var→/tmp
// 为 tmpfs)→ 重启必丢(GitHub #10)。UCI 记录用户经 LuCI 表达的选择,重启后由 watchdog 经
// restore_exit_node 恢复一次;经 CLI/桌面端做的选择不进 UCI(LuCI 只对自己的
// 操作负责,重启后以 LuCI 配置为准)。
function _persist_exit_node(id) {
    let c = uci.cursor();
    if (c.get('netbird', 'settings') == null)
        c.set('netbird', 'settings', 'netbird');
    if (id != null && length(id) > 0)
        c.set('netbird', 'settings', 'exit_node', id);
    else
        c.delete('netbird', 'settings', 'exit_node');
    _uci_commit(c, 'netbird');
}

// ============================================================================
// 改动 1：netbird 守护进程日志读取（get_logs 数据源）
// ============================================================================
// netbird daemon 把客户端日志写到 client.log 文件（默认 /var/log/netbird/），不进
// syslog；格式 `<RFC3339> <LEVEL> [peer: <key>]?(可选) <源文件:行>: <消息>`，含真实
// peer 握手/relay/连接活动。文件大（~12MB），故 tail -n <limit> 只读尾部。
//
// 路径不硬编码为唯一值：候选列表逐一探测（env override → 默认 → 其他发行版常见位置），
// 命中第一个存在的即用。全不存在则回退 logread -e netbird（兼容日志走 syslog 的部署）。
//
// 安全：候选路径与命令均字面常量（无用户输入）；limit 由 caller clamp 为 1..1000 整数后
// 传入，参与命令拼接安全（防注入）。BusyBox 无 timeout（沿用 lib 降级，logread/tail
// 读文件后立即退出，无需 timeout）。

// _daemon_log_path() → string|null：探测 netbird 守护日志文件路径。
// 候选序：NB_LOG_PATH env → /var/log/netbird/client.log（默认）→ 其他常见位置。
function _daemon_log_path() {
    let env_path = getenv('NB_LOG_PATH');
    if (type(env_path) == 'string' && length(env_path) > 0 && access(env_path, 'f'))
        return env_path;
    let candidates = [
        '/var/log/netbird/client.log',   // 默认（0.72.4）
        '/var/log/netbird.log',          // 部分发行版扁平布局
        '/tmp/log/netbird/client.log',   // tmpfs 日志布局
    ];
    for (let p in candidates) {
        if (access(p, 'f'))
            return p;
    }
    return null;
}

// _split_nonempty(buf) → [行...]：按 \n 切并丢弃空行（含末尾 trailing \n）。
function _split_nonempty(buf) {
    let lines = [];
    if (buf == null || length(buf) == 0)
        return lines;
    for (let ln in split(buf, '\n')) {
        if (length(ln) > 0)
            push(lines, ln);
    }
    return lines;
}

// _read_daemon_logs(limit) → { lines:[...], source:'daemon'|'syslog', truncated:bool }
// limit 必须是 caller 已 clamp 的 1..1000 整数。
function _read_daemon_logs(limit) {
    let path = _daemon_log_path();
    if (path != null) {
        // tail -n <limit> 读尾部（文件大，绝不全读）；path 字面常量、limit 已 clamp 整数。
        // 2>/dev/null 吞 tail 自身错误（如临时权限问题），失败时 buf 为空走友好空态。
        let cmd = 'tail -n ' + limit + ' ' + shell_quote(path) + ' 2>/dev/null';
        let fd = popen(cmd, 'r'); // shell-audit-ok: path 经 shell_quote，limit 为 clamp 整数
        let buf = '';
        if (fd != null) {
            buf = fd.read('all') || '';
            fd.close();
        }
        // tail 已限到 limit 行；truncated 表示文件还有更早的日志被截掉（行数恰为 limit 时近似判定）。
        let lines = _split_nonempty(buf);
        return { lines: lines, source: 'daemon', truncated: length(lines) >= limit };
    }

    // 回退：logread -e netbird（日志走 syslog 的部署）。读环形缓冲后立即退出，无需 timeout。
    let cmd = 'logread -e netbird 2>/dev/null';
    let fd = popen(cmd, 'r'); // shell-audit-ok: cmd 为纯字面量，无变量插值
    let buf = '';
    if (fd != null) {
        buf = fd.read('all') || '';
        fd.close();
    }
    return { lines: _split_nonempty(buf), source: 'syslog', truncated: false };
}

// _line_mentions_auth_problem(line) → bool：只挑 NetBird 认证/注册相关日志。
function _line_mentions_auth_problem(line) {
    if (line == null || length(line) == 0)
        return false;
    return !!match(line, /setup[ -]key|peer auth method|PermissionDenied|Unauthenticated|code\s*=\s*NotFound|couldn't add peer|login has expired|peer not found|removed from network/i);
}

// _classify_auth_failure(text) → { message, hint } | null
// 按 NetBird CLI/daemon 原生错误语义归类；不伪造“未知错误”。
function _classify_auth_failure(text) {
    if (text == null || length(text) == 0)
        return null;

    if (match(text, /setup[ -]key is invalid|invalid setup[ -]key|setup[ -]key.*(expired|revoked|disabled|usage limit|not found|already used)|couldn't add peer:\s*setup[ -]key/i)) {
        return {
            message: 'Authentication failed: the setup key was rejected by the NetBird management server.',
            hint: 'NetBird was stopped to avoid retrying forever. Generate a new setup key and connect again.',
        };
    }

    if (match(text, /no peer auth method provided|please use a setup[ -]key|setup[ -]key.*missing/i)) {
        return {
            message: 'Authentication failed: NetBird did not receive a valid setup key.',
            hint: 'NetBird was stopped to avoid retrying forever. Enter a new setup key and connect — re-registering does not require deregistering first, even if the server was rebuilt or this device was removed there.',
        };
    }

    if (match(text, /peer login has expired|login has expired|peer not found|not registered|removed from network|peer.*(removed|deleted)/i)) {
        return {
            message: 'Authentication failed: this peer is no longer accepted by the management server.',
            hint: 'NetBird was stopped to avoid retrying forever. Generate a new setup key and connect again — no need to deregister first; this also recovers a device orphaned by a rebuilt management server.',
        };
    }

    if (match(text, /code\s*=\s*(PermissionDenied|Unauthenticated|NotFound)|rpc error:\s*code\s*=\s*(PermissionDenied|Unauthenticated|NotFound)/i)) {
        return {
            message: 'Authentication failed: the management server rejected this peer.',
            hint: 'NetBird was stopped to avoid retrying forever. Check whether the setup key is valid or whether this device was removed from NetBird.',
        };
    }

    return null;
}

// _lines_added_since(before_text, after_text) → 本次尝试新增的日志行。
// 按行做多重集合差:before 出现过的行逐条抵消,超出 before 计数的行才算新增,
// 重复行的真新增仍能识别;日志窗口滑动或乱序也不受影响。
function _lines_added_since(before_text, after_text) {
    let before_count = {};
    for (let l in split(before_text || '', '\n')) {
        if (length(l) == 0)
            continue;
        before_count[l] = (before_count[l] != null ? before_count[l] : 0) + 1;
    }
    let added = '';
    for (let l in split(after_text || '', '\n')) {
        if (length(l) == 0)
            continue;
        if (before_count[l] != null && before_count[l] > 0)
            before_count[l] = before_count[l] - 1;
        else
            added += l + '\n';
    }
    return added;
}

// _auth_failure_from_attempt(stdout, log_before, log_after) → { message, hint } | null
// CLI 输出直接命中立即采信;日志只看本次尝试新增的认证相关行,避免旧错误污染。
function _auth_failure_from_attempt(stdout, log_before, log_after) {
    let direct = _classify_auth_failure(stdout || '');
    if (direct != null)
        return direct;
    let new_text = '';
    for (let l in split(_lines_added_since(log_before, log_after), '\n')) {
        if (_line_mentions_auth_problem(l))
            new_text += l + '\n';
    }
    return (length(new_text) > 0) ? _classify_auth_failure(new_text) : null;
}

// 不做字节尾截断:截断会切出半行,破坏 _lines_added_since 的按行差分;行数已由 limit 限定。
function _recent_log_text(limit) {
    let src = _read_daemon_logs(limit || 100);
    let text = '';
    for (let line in (src.lines || []))
        text += line + '\n';
    return text;
}

// _strip_local_ipc_lines(text) — 去掉 CLI 与本机 daemon 之间 gRPC 的日志行。
// 这些行里也有 transport is closing、Unavailable 等字样,但说明不了管理服务器是否可达。
function _strip_local_ipc_lines(text) {
    let kept = '';
    for (let l in split(text || '', '\n')) {
        if (length(l) > 0 && !match(l, /Server\.processUnaryRPC|dial unix |unix:\/\/|netbird\.sock|failed to connect to daemon|error reading from server|code = DeadlineExceeded desc = context deadline exceeded/))
            kept += l + '\n';
    }
    return kept;
}

function _classify_transient_connect_failure(text) {
    if (text == null || length(text) == 0)
        return null;
    if (match(text, /Unavailable|DeadlineExceeded|connection refused|i\/o timeout|network is unreachable|no such host|temporary failure|TLS handshake timeout|context deadline exceeded|keepalive ping failed|transport is closing|connection reset|timeout after/i)) {
        return {
            message: 'The management server is temporarily unreachable.',
            hint: 'Automatic reconnect will keep trying while the desired state is connected.',
        };
    }
    return null;
}

// ============================================================================
// OpenWRT 防火墙自动化辅助（setup_firewall_zone / setup_forwarding /
//     get_automation_status / teardown_automation）—— zone 直接绑定 netbird 设备
// ============================================================================
//
// zone 设备直绑设计（根治远程锁死/wt0 flush）：**不再为 netbird 自管设备创建 OpenWRT
// network 接口**。firewall zone `netbird` 直接 `list device '<iface>'`（iface=设置接口名,
// 默认 wt0）绑定 → 只 reload firewall、绝不 reload network → 零 flush、零中断、零远程锁死。
// 旧设计创建 `network.netbird`(proto=none)+ reload network 会让 netifd flush 掉 netbird
// daemon 写的 overlay IP/对端子网路由,且 netbird 不自愈（只有 restart 能恢复）。
//
// 安全红线（贯穿各方法）：
//   - 只增不改不删既有：本模块仅写 named section `firewall.netbird` (zone) 与
//     `firewall.lan_to_netbird` / `firewall.netbird_to_lan` (forwarding)。
//     绝不触碰 lan / wan / 任何其他 zone / 其他 forwarding / 匿名 section。
//     （teardown 另含对旧版残留 `network.netbird` 接口的防御性清理,见该函数。）
//   - forwarding 默认全关（opt-in）：setup_firewall_zone **不写任何 forwarding**；
//     仅 setup_forwarding 在 caller 显式传 true 时创建对应那一条。
//   - 幂等：各方法均用固定 named section 作幂等键，重复调用结果一致、不产生重复 section。
//
// 设计：自动化拆分；interface_name 不硬编码。

// 固定 named section 名（幂等键）。zone/forwarding 用 named section 而非匿名，
// 这样存在性判定 = c.get(config, name) 是否为对应 type，增删无需扫描匹配。
// _NB_IFACE_SECTION 在 zone 设备直绑设计下不再创建,仅 teardown 的旧版残留清理引用它。
const _NB_IFACE_SECTION = 'netbird';        // /etc/config/network  config interface 'netbird'（旧版残留）
const _NB_ZONE_SECTION  = 'netbird';        // /etc/config/firewall config zone 'netbird'
const _NB_FWD_L2N       = 'lan_to_netbird'; // src=lan  dest=netbird
const _NB_FWD_N2L       = 'netbird_to_lan'; // src=netbird dest=lan

// _nb_interface_name() — 从 UCI 读 netbird.settings.interface_name，默认 wt0。
// 经接口名格式校验（与 settings.js 同规则：首字母 + [a-zA-Z0-9_-]，长 1..15）；
// 非法（被篡改的 UCI）降级回 wt0，避免把垃圾写进 network.device。
function _nb_interface_name() {
    let c = uci.cursor();
    let v = c.get('netbird', 'settings', 'interface_name');
    if (type(v) != 'string' || length(v) == 0)
        return 'wt0';
    if (!match(v, /^[a-zA-Z][a-zA-Z0-9_-]{0,14}$/))
        return 'wt0';
    return v;
}

// _run_reload(which) — reload firewall（白名单，纯字面命令，5s timeout 降级）。
// 白名单**只含 firewall、故意不含 network**——本模块绝不 reload network
// （会 flush wt0 的 overlay IP/route 且 netbird 不自愈 → 远程锁死）。这把「不 reload network」
// 从约定升级为**代码强制**：任何误传 'network' 都会 die()，杜绝回归。
const _NB_RELOAD = { firewall: '/etc/init.d/firewall reload' };
function _run_reload(which) {
    let base = _NB_RELOAD[which];
    if (base == null)
        die(sprintf('_run_reload: illegal target "%s"', which));  // caller bug 立即崩（含误传 network）
    let cmd = _to(base + ' 2>&1');
    let fd = popen(cmd, 'r'); // shell-audit-ok: cmd 由 _NB_RELOAD 白名单字面量拼接，which 经 die() 断言
    if (fd == null)
        return false;
    fd.read('all');
    let rc = fd.close();
    return (rc == 0 || rc == null);  // reload 失败不阻断业务（写已 commit），仅影响即时生效
}

// _fwd_exists(c, name, want_src, want_dest) — 判定 named forwarding 是否为我们这条
// 特定 (src,dest) 组合。仅当 type=forwarding 且 src/dest 双匹配才算「我们的」，
// 防止误删/误判被复用为同名的他人 section。
function _fwd_exists(c, name, want_src, want_dest) {
    if (c.get('firewall', name) != 'forwarding')
        return false;
    return c.get('firewall', name, 'src') == want_src &&
           c.get('firewall', name, 'dest') == want_dest;
}

// _ensure_forwarding(c, name, src, dest) — 幂等确保某条 forwarding 存在（不 commit）。
// 返回 'created' | 'unchanged'。section 不存在则创建并 set type；已是我们这条则不动。
function _ensure_forwarding(c, name, src, dest) {
    if (_fwd_exists(c, name, src, dest))
        return 'unchanged';
    c.set('firewall', name, 'forwarding');
    c.set('firewall', name, 'src', src);
    c.set('firewall', name, 'dest', dest);
    c.set('firewall', 'nb_route', name, '1');
    return 'created';
}

// _remove_forwarding(c, name, src, dest) — 幂等删除我们这条 forwarding（不 commit）。
// 仅当确认是我们这条特定 (src,dest) 才删，绝不碰别的 forwarding（如默认 lan→wan）。
// 返回 'removed' | 'absent'。
function _remove_forwarding(c, name, src, dest) {
    if (!_fwd_exists(c, name, src, dest))
        return 'absent';
    c.delete('firewall', name);
    c.delete('firewall', 'nb_route', name);
    return 'removed';
}

// setup_firewall_zone — 幂等创建/更新 firewall zone 'netbird'（zone 直接绑定 netbird 设备）。
// input/output/forward=ACCEPT、masq=1、mtu_fix=1、`list device '<iface>'`（iface=设置
// 接口名,默认 wt0,经格式校验;不写死）。**不再 option network**（不创建 network.netbird
// 接口）→ 只 reload firewall、绝不 reload network → 零 flush（根治远程锁死）。
// fw4 用 iifname/oifname '<iface>' 按名匹配（设备未建也能先挂规则）。
// **不写任何 forwarding**（forwarding 默认全关,由 setup_forwarding opt-in）。绝不触碰
// lan/wan 等既有 zone。幂等：固定 named section,重复调用结果一致。
function _do_setup_firewall_zone() {
    if (!_fw_policy.guard(uci.cursor(), _nb_interface_name()))
        return err(CODE.INVALID_INPUT, 'Firewall policy conflict. Review the Network tab.');
    let iface = _nb_interface_name();
    let c = uci.cursor();
    let existed = (c.get('firewall', _NB_ZONE_SECTION) == 'zone');

    c.set('firewall', 'nb_route', 'nb_route');
    c.set('firewall', 'nb_route', 'owner', 'luci_netbird_v1');
    c.set('firewall', 'nb_route', 'device', iface);
    c.set('firewall', _NB_ZONE_SECTION, 'zone');
    c.set('firewall', _NB_ZONE_SECTION, 'name', 'netbird');
    c.set('firewall', _NB_ZONE_SECTION, 'input', 'ACCEPT');
    c.set('firewall', _NB_ZONE_SECTION, 'output', 'ACCEPT');
    c.set('firewall', _NB_ZONE_SECTION, 'forward', 'ACCEPT');
    c.set('firewall', _NB_ZONE_SECTION, 'masq', '1');
    c.set('firewall', _NB_ZONE_SECTION, 'mtu_fix', '1');
    // zone 直接 `list device '<iface>'` 绑定 netbird 自管设备。
    c.set('firewall', _NB_ZONE_SECTION, 'device', [ iface ]);
    // 清理旧版（option network 绑定）升级残留：删 network 选项,避免悬空引用已不存在的
    // network.netbird 接口 section（删不存在 = no-op）。
    c.delete('firewall', _NB_ZONE_SECTION, 'network');
    _uci_commit(c, 'firewall');
    let reloaded = _run_reload('firewall');

    return ok({
        created: !existed,
        updated: existed,
        zone: 'netbird',
        device: iface,
        reload_ok: reloaded,   // false = UCI 已写但 fw4 即时重载失败(下次 reload/重启仍生效)
    });
}

// _netbird_route_cidrs() — 经 netbird 设备路由的"具体"子网 CIDR 列表(overlay + 对端子网,
// IPv4 + IPv6,**前缀 ≥ /8**,排除 IPv6 链路本地 fe80)。两处 conntrack flush 的共用发现逻辑
// (DRY:避免"只发现 overlay、漏对端子网/IPv6"的漂移——正是该缺陷的根因)。
// 动态读路由表,不硬编码网段(改设备名/换网段/IPv6 自动适配)。
// 安全下限 /8(安全红线):exit-node 模式 netbird 可能把默认/近默认路由(/0~/7,如 0.0.0.0/0//2、
// ::/0)指向本设备,flush 这些会变相(近)全表 flush(误冲 LAN/WAN/SSH/管理流);netbird overlay
// (100.x /10~/16)与对端子网(/8~/32)都 ≥8,故 /8 floor 只挡近默认、不误伤具体子网。/0 默认在
// `ip route` 显示为 "default" 关键字本就不匹配 CIDR 正则;multicast/local 等关键字开头行同样天然跳过。
// 返回数组,每项 { cidr, v6 }。ucode 不 hoist:本 helper + _ct_delete 定义在两个 flush 调用方之前。
function _netbird_route_cidrs() {
    let dev = _nb_interface_name();
    if (dev == null || length(dev) == 0)
        return [];
    let qdev = shell_quote(dev);
    let out = [];
    let fd = popen('ip route show table all dev ' + qdev + ' 2>/dev/null', 'r');
    if (fd != null) {
        let s = fd.read('all') || ''; fd.close();
        for (let line in split(s, '\n')) {
            let m = match(trim(line), /^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\/([0-9]+)/);
            if (m && (m[2] * 1) >= 8)
                push(out, { cidr: m[1] + '/' + m[2], v6: false });
        }
    }
    fd = popen('ip -6 route show table all dev ' + qdev + ' 2>/dev/null', 'r');   // IPv6 需 -6
    if (fd != null) {
        let s = fd.read('all') || ''; fd.close();
        for (let line in split(s, '\n')) {
            let t = trim(line);
            if (match(t, /^fe80/i))
                continue;
            let m = match(t, /^([0-9a-fA-F:]+)\/([0-9]+)/);
            if (m && (m[2] * 1) >= 8)
                push(out, { cidr: m[1] + '/' + m[2], v6: true });
        }
    }
    return out;
}

// _ct_delete(cidr, v6, flag) — best-effort 删 conntrack(flag '-d' 按目的 / '-s' 按源;v6 加 -f ipv6)。
function _ct_delete(cidr, v6, flag) {
    let fam = v6 ? '-f ipv6 ' : '';
    system('conntrack -D ' + fam + flag + ' ' + shell_quote(cidr) + ' >/dev/null 2>&1');
}

// _flush_netbird_conntrack(mode) — 取消某向 forwarding 后,定向冲掉该向已建 conntrack 流。
// 背景:fw4 删某向规则后**新**流被 drop,但 `ct established,related
// accept` 让**已建**流继续(用户连续 ping 时取消勾选,旧流不断,误以为「开关无效」)。删某向时定向
// `conntrack -D` 冲该向流。mode 'l2n' 冲 LAN→mesh(按目的 -d:原始目的是 mesh 子网);'n2l' 冲
// mesh→LAN(按源 -s:原始源是 mesh 子网)。
// **修正:冲 _netbird_route_cidrs() 全部子网(overlay + 对端子网 + IPv6),
// 不再只冲 overlay**——原只冲 overlay(100.x),漏了对端子网(如 10.20.1.0/24),致"取消 LAN→NetBird
// 转发对端子网的已建流不被冲、需重连才生效"(如 ping 10.20.1.3 取消后仍通)。best-effort:缺
// conntrack 工具则跳过。
function _flush_netbird_conntrack(mode) {
    if (!access('/usr/sbin/conntrack', 'x') && !access('/usr/bin/conntrack', 'x'))
        return;
    let flag = (mode == 'l2n') ? '-d' : '-s';
    for (let r in _netbird_route_cidrs())
        _ct_delete(r.cidr, r.v6, flag);
}

// _flush_reconnect_conntrack() — do_up 重连成功后,等 netbird 把对端子网路由装回来,再 flush 掉经
// netbird 设备路由的在途 conntrack(**两向都冲**:在途流可能是 LAN→mesh 或 mesh→LAN),强制按恢复
// 后的路由重建。背景:netbird down→up 后那几秒对端子网路由(独立策略表 7120)尚未恢复,
// 在途持续转发流被 conntrack 钉死在错误路由(落 br-lan)且持续流量保活永不过期 → 不自愈直到 flush。
// zone 设备直绑(不建 network 接口)去掉 netifd 接口,连带去掉了接口 flap 时 netifd 的自动 conntrack flush,使此问题暴露。
// 守安全红线见 _netbird_route_cidrs(只 flush ≥/8 具体子网,绝不全表)。仅 netbird zone 已建时执行。
function _flush_reconnect_conntrack() {
    if (!access('/usr/sbin/conntrack', 'x') && !access('/usr/bin/conntrack', 'x'))
        return;
    let c = uci.cursor();
    if (c.get('firewall', _NB_ZONE_SECTION) != 'zone')
        return;  // 未做 netbird 转发集成:无转发流,免轮询延时
    // 等对端子网路由恢复:轮询直到具体子网 ≥2 条(overlay + ≥1 对端子网),或 ~8s 超时。
    // 过早 flush 会被在途流重新钉到错路由(路由滞后)。
    let cidrs = [];
    for (let i = 0; i < 8; i++) {
        cidrs = _netbird_route_cidrs();
        if (length(cidrs) >= 2)
            break;
        system('sleep 1');
    }
    for (let r in cidrs) {
        _ct_delete(r.cidr, r.v6, '-d');
        _ct_delete(r.cidr, r.v6, '-s');
    }
}

// setup_forwarding(args) — 幂等增删 lan↔netbird 两条 forwarding。
// args { lan_to_netbird:bool, netbird_to_lan:bool }：true→确保存在，false→删除我们这条。
// 仅操作 _NB_FWD_L2N / _NB_FWD_N2L 两条特定 (src,dest)；绝不碰别的 forwarding。
// 开转发时按需建前置 zone:启用任一向转发前,若 netbird zone 缺失则先幂等建好——
// 转发规则 src/dest 引用 fw4 zone(netbird),缺 zone 会写成**悬空引用而静默不生效**(评审核出的真断层)。
// _do_setup_firewall_zone 只 reload firewall(zone 设备绑定,无 network 接口),
// 故全程**不 reload network、零 flush**——开转发对 wt0 数据面零中断(根治远程锁死)。
function _do_setup_forwarding(req) {
    if (!_fw_policy.guard(uci.cursor(), _nb_interface_name()))
        return err(CODE.INVALID_INPUT, 'Firewall policy conflict. Review the Network tab.');
    let a = (req != null && req.args != null) ? req.args : (req || {});
    let want_l2n = !!a.lan_to_netbird;
    let want_n2l = !!a.netbird_to_lan;

    // 启用转发前确保前置 zone(幂等复用 _do_setup_firewall_zone,自带 commit + reload firewall)。
    // 不再创建 network 接口,只需 zone(forwarding 引用它);zone 设备绑定 wt0,无 network reload。
    let auto_created_zone = false;
    if (want_l2n || want_n2l) {
        let cc = uci.cursor();
        if (cc.get('firewall', _NB_ZONE_SECTION) != 'zone') {
            let setup = _do_setup_firewall_zone();
            if (!setup.ok) return setup;
            auto_created_zone = true;
        }
    }

    let c = uci.cursor();
    let r_l2n = want_l2n
        ? _ensure_forwarding(c, _NB_FWD_L2N, 'lan', 'netbird')
        : _remove_forwarding(c, _NB_FWD_L2N, 'lan', 'netbird');
    let r_n2l = want_n2l
        ? _ensure_forwarding(c, _NB_FWD_N2L, 'netbird', 'lan')
        : _remove_forwarding(c, _NB_FWD_N2L, 'netbird', 'lan');

    _uci_commit(c, 'firewall');
    let reloaded = _run_reload('firewall');

    // 删某向后定向冲该向已建 conntrack,让「取消勾选」对已建连接也即时生效(取消转发即时生效)。
    if (!want_l2n) _flush_netbird_conntrack('l2n');
    if (!want_n2l) _flush_netbird_conntrack('n2l');

    return ok({
        lan_to_netbird: want_l2n,
        netbird_to_lan: want_n2l,
        lan_to_netbird_action: r_l2n,
        netbird_to_lan_action: r_n2l,
        auto_created_zone: auto_created_zone,
        reload_ok: reloaded,
    });
}

// get_automation_status — 读当前装配态供 UI 显示（纯读，任何态 ok:true）。
// 报 zone_exists + zone_device（zone 绑定的设备名）+ 两向 forwarding bool。
// 不再有 interface 概念（zone 直接设备绑定,无 network.netbird 接口）。
function _do_get_automation_status() {
    let c = uci.cursor();
    let zone_exists = (c.get('firewall', _NB_ZONE_SECTION) == 'zone');
    let zone_device = '';
    if (zone_exists) {
        // device 是 list option：uci 返数组（取首元）或字符串（旧式单值）。
        let dev = c.get('firewall', _NB_ZONE_SECTION, 'device');
        if (type(dev) == 'array')
            zone_device = (length(dev) > 0) ? (dev[0] || '') : '';
        else if (type(dev) == 'string')
            zone_device = dev;
    }
    return ok({
        ..._fw_policy.status(c, _nb_interface_name()),
        zone_exists: zone_exists,
        zone_device: zone_device,
        lan_to_netbird: _fwd_exists(c, _NB_FWD_L2N, 'lan', 'netbird'),
        netbird_to_lan: _fwd_exists(c, _NB_FWD_N2L, 'netbird', 'lan'),
    });
}

// teardown_automation — setup_* 的逆操作：幂等拆除 OpenWRT 对 netbird 的封装。
// 删 `firewall.lan_to_netbird` / `firewall.netbird_to_lan`（两条 forwarding）+ zone `netbird`。
// **只删这几个 named section，绝不碰 lan/wan/其他 zone/其他 forwarding/匿名 section**
// （与 setup_* 同一红线）。删的是「OpenWRT 对 wtX 的封装/分区」，**不杀 netbird daemon
// 自管的 wtX 内核网卡**（zone 删除只 reload firewall,撤规则,不动设备/IP/route）。
//
function _do_teardown_automation() {
    if (!_fw_policy.guard(uci.cursor(), _nb_interface_name()))
        return err(CODE.INVALID_INPUT, 'Firewall policy conflict. Review the Network tab.');
    let c = uci.cursor();

    // 1. 删两条 forwarding（仅我们这条特定 src/dest，_remove_forwarding 已 type-guard）
    let r_l2n = _remove_forwarding(c, _NB_FWD_L2N, 'lan', 'netbird');
    let r_n2l = _remove_forwarding(c, _NB_FWD_N2L, 'netbird', 'lan');

    // 2. 删 zone netbird（仅当确是 zone type，防误删被复用为同名的他人 section）
    let zone_existed = (c.get('firewall', _NB_ZONE_SECTION) == 'zone');
    if (zone_existed)
        c.delete('firewall', _NB_ZONE_SECTION);
    c.delete('firewall', 'nb_route');
    _uci_commit(c, 'firewall');

    // 只 reload firewall（撤 netbird zone 规则,安全相关;reload network 会断 netbird,故意不做）。
    let reloaded = _run_reload('firewall');

    return ok({
        interface_removed: false,
        zone_removed: zone_existed,
        lan_to_netbird_action: r_l2n,   // 'removed' | 'absent'
        netbird_to_lan_action: r_n2l,
        reload_ok: reloaded,
    });
}

// ============================================================================
// netbird 二进制管理（get_binary_info / update_binary）
// ============================================================================
//
// 用户意向：官方最新版为主、opkg 保底。get_binary_info 展示三方版本（运行中 /
// opkg 包元数据 / GitHub 最新稳定），update_binary 一键下载校验并原地替换二进制。
//
// 磁盘约束（务必遵守）：目标机 overlay 通常紧张（常见十几~几十 MB），官方二进制约 39MB。绝不在
// overlay 留二进制副本/备份（双份撑爆→二进制写坏→daemon 崩）。正确做法：
// tgz 下到 /tmp（tmpfs ~875MB）→ /tmp 解压 → 原地 `cp /tmp/netbird <bin>`
// （cp 先 truncate 目标释放旧空间再写，净增 0）→ 清 /tmp。备份只备到 /tmp。
//
// 安全：先 sha256 校验再安装，不符立即中止（绝不安装未校验二进制）。所有动态值
// （bin 路径 / 版本号 / arch / URL）经 shell_quote 或正则白名单后再拼接（防注入）。
// 版本号/arch 在拼 URL 前过严格正则，杜绝注入。

// netbird release 上游 linux 架构：386/amd64/arm64/armv6 + mips/mipsle/mips64/mips64le
// （各 hard/softfloat；无 armv7/riscv64/ppc64le。2026-06 核实 v0.72.4 资产）。
// 本 _arch_map 仅映射「release 自动选包」支持的 4 架构(amd64/arm64/386/armv6)：armv7 用
// armv6 二进制;mips 的浮点 ABI(hard/soft)无法由 uname -m 可靠判定,自动选包不覆盖——
// mips/riscv 等设备走「系统软件源」(feed 按本机架构分发,_native_emachine 校验)或自定义 URL
// (贴精确资产)。
// _arch_map(uname_m) → netbird arch | '' （未知架构返空，由调用方友好提示）
function _arch_map(m) {
    let map = {
        'x86_64':  'amd64',
        'amd64':   'amd64',
        'aarch64': 'arm64',
        'arm64':   'arm64',
        'i386':    '386',
        'i486':    '386',
        'i586':    '386',
        'i686':    '386',
        'x86':     '386',
        // 32-bit ARM：netbird 仅发布 armv6（向下兼容多数 armv7 设备）
        'armv7l':  'armv6',
        'armv6l':  'armv6',
        'armv5l':  'armv6',
        'arm':     'armv6',
    };
    return (m != null && map[m] != null) ? map[m] : '';
}

// _detect_arch() → { uname_m, arch }。uname -m 一次（无用户输入，纯字面命令）。
function _detect_arch() {
    let fd = popen('uname -m 2>/dev/null', 'r'); // shell-audit-ok: 纯字面常量
    let m = '';
    if (fd != null) {
        let raw = fd.read('all') || '';
        fd.close();
        m = trim(raw);
    }
    return { uname_m: m, arch: _arch_map(m) };
}

// _parse_version_output(s) → 'X.Y.Z' | '' ：从 `netbird version` 输出抽语义版本号。
// 0.72.4 的 stdout 即裸 "0.72.4"；亦容忍带前缀/后缀的形态（取首个 x.y.z）。
function _parse_version_output(s) {
    if (type(s) != 'string' || length(s) == 0)
        return '';
    let mm = match(s, /([0-9]+\.[0-9]+\.[0-9]+)/);
    return mm ? mm[1] : '';
}

// _running_version(bin) → 运行中 daemon 版本号 'X.Y.Z' | ''。
// 取序：status --json 顶层 daemonVersion → `netbird version` 解析 → ''。
// status --json 仅在能取到时用；BusyBox 无 timeout，version 短命令降级透传。
function _running_version(bin) {
    if (bin == null || length(bin) == 0)
        return '';
    let js = fetch_status_json(bin);
    if (js.ok && js.data != null && type(js.data.daemonVersion) == 'string' &&
        length(js.data.daemonVersion) > 0)
        return js.data.daemonVersion;
    // fallback：netbird version（bin 经 shell_quote；version 为字面常量）
    let base = shell_quote(bin) + ' version 2>&1';
    let cmd = _to(base);
    let fd = popen(cmd, 'r'); // shell-audit-ok: bin 经 shell_quote，version 字面
    if (fd == null)
        return '';
    let raw = fd.read('all') || '';
    fd.close();
    return _parse_version_output(raw);
}

const _NB_DL_STATUS = '/tmp/luci-netbird-binary-download.status';
const _NB_DL_CANCEL = '/tmp/luci-netbird-binary-download.cancel';
const _NB_DL_WORKER_LOG = '/tmp/luci-netbird-binary-download.worker.log';
// 后台下载 worker 的 PID。进度文件没有可靠的 pid 字段(各阶段写入时都会重写),单独存放;
// worker 被 OOM/崩溃杀掉后,查询进度时据此发现并把卡住的中间态改为失败。
const _NB_DL_WORKER_PID = '/tmp/luci-netbird-binary-download.pid';

// _pid_runs(pid, needle) → bool:进程存在且命令行含 needle(防 PID 复用后误判/误杀)。
function _pid_runs(pid, needle) {
    if (!match(pid || '', /^[0-9]+$/))
        return false;
    let fd = open('/proc/' + pid + '/cmdline', 'r');
    if (fd == null)
        return false;
    let cl = fd.read('all') || '';
    fd.close();
    return index(cl, needle) >= 0;
}

function _read_small_text(path) {
    let fd = open(path, 'r');
    if (fd == null)
        return '';
    let t = fd.read(64) || '';
    fd.close();
    return trim(t);
}

// 二进制操作互斥锁(mkdir 原子创建)。锁目录里记录持锁进程(popen 的 sh 的父进程,即 rpcd 或
// 后台 worker)的 PID:持有者被 OOM/崩溃杀掉时锁不会释放,之后所有二进制操作都报"进行中"直到重启。
const _NB_BINOP_LOCK = '/tmp/nb-binop.lock';

// _binop_lock_stale() → bool:锁存在但持有者已不在。无持有者记录的旧锁(旧版本留下)超过 10 分钟视为残留。
function _binop_lock_stale() {
    let st = stat(_NB_BINOP_LOCK);
    if (st == null)
        return false;
    let owner = _read_small_text(_NB_BINOP_LOCK + '/owner');
    if (length(owner) > 0)
        return !_pid_runs(owner, 'ucode') && !_pid_runs(owner, 'rpcd') &&
            !_pid_runs(owner, '/etc/init.d/netbird-settings');
    return time() - st.mtime > 600;
}

// _progress_download_cmd(fetcher,out,secs,total) — 包装实际下载器,每秒写状态文件并响应取消。
// total 为 0/正数时写进度;null 表示仅复用原墙钟 watchdog,不污染当前下载进度状态。
function _progress_download_cmd(fetcher, out, secs, total) {
    let bounded = (secs != null && secs > 0);
    let emit = (total != null);
    let qout = shell_quote(out);
    let qstatus = shell_quote(_NB_DL_STATUS);
    let qcancel = shell_quote(_NB_DL_CANCEL);
    let qtotal = shell_quote((total != null && total > 0) ? `${total}` : '0');

    let write_progress =
        'now=$(date +%s); size=0; [ -f ' + qout + ' ] && size=$(wc -c < ' + qout + ' 2>/dev/null | tr -d " "); ' +
        'elapsed=$((now-started)); [ "$elapsed" -lt 1 ] && elapsed=1; speed=$((size/elapsed)); ' +
        '{ echo phase=downloading; echo started="$started"; echo updated="$now"; echo pid="$__dlp"; ' +
        'echo downloaded="$size"; echo total=' + qtotal + '; echo elapsed="$elapsed"; echo speed="$speed"; } > ' + qstatus;

    let final_progress =
        'now=$(date +%s); size=0; [ -f ' + qout + ' ] && size=$(wc -c < ' + qout + ' 2>/dev/null | tr -d " "); ' +
        'elapsed=$((now-started)); [ "$elapsed" -lt 1 ] && elapsed=1; speed=$((size/elapsed)); ';

    let cmd = fetcher + ' & __dlp=$!; started=$(date +%s); ';
    if (emit)
        cmd += write_progress + '; ';
    cmd += 'while kill -0 $__dlp 2>/dev/null; do ';
    if (emit)
        cmd += write_progress + '; ';
    cmd += 'if [ -f ' + qcancel + ' ]; then kill -9 $__dlp 2>/dev/null; wait $__dlp 2>/dev/null; ';
    if (emit)
        cmd += final_progress + '{ echo phase=canceled; echo started="$started"; echo updated="$now"; echo pid=; echo downloaded="$size"; echo total=' + qtotal + '; echo elapsed="$elapsed"; echo speed="$speed"; echo message="Download stopped by user."; } > ' + qstatus + '; ';
    cmd += 'exit 130; fi; ';
    if (bounded) {
        cmd += 'now=$(date +%s); elapsed=$((now-started)); if [ "$elapsed" -ge ' + secs + ' ]; then kill -9 $__dlp 2>/dev/null; wait $__dlp 2>/dev/null; ';
        if (emit)
            cmd += final_progress + '{ echo phase=failed; echo started="$started"; echo updated="$now"; echo pid=; echo downloaded="$size"; echo total=' + qtotal + '; echo elapsed="$elapsed"; echo speed="$speed"; echo message="Download timed out."; } > ' + qstatus + '; ';
        cmd += 'exit 124; fi; ';
    }
    cmd += 'sleep 1; done; wait $__dlp 2>/dev/null; rc=$?; ';
    if (emit)
        cmd += final_progress + 'if [ -f ' + qcancel + ' ]; then rc=130; phase=canceled; msg="Download stopped by user."; elif [ "$rc" -eq 0 ]; then phase=downloaded; msg="Download complete."; else phase=failed; msg="Download failed."; fi; ' +
               '{ echo phase="$phase"; echo started="$started"; echo updated="$now"; echo pid=; echo downloaded="$size"; echo total=' + qtotal + '; echo elapsed="$elapsed"; echo speed="$speed"; echo message="$msg"; } > ' + qstatus + '; ';
    cmd += 'exit $rc';
    return cmd;
}

function _download_headers(headers, kind) {
    let out = '';
    if (headers == null)
        return out;
    if (type(headers) != 'array')
        headers = [ headers ];
    for (let h in headers) {
        if (type(h) != 'string' || length(h) == 0)
            continue;
        if (kind == 'curl')
            out += ' -H ' + shell_quote(h);
        else
            out += ' --header=' + shell_quote(h);
    }
    return out;
}

// _dl_tool() → 'curl'|'uclient-fetch'|'wget':_dl_cmd 实际使用的下载器(同一优先级)。
function _dl_tool() {
    if (access('/usr/bin/curl', 'x') || access('/bin/curl', 'x'))
        return 'curl';
    return (access('/bin/uclient-fetch', 'x') || access('/usr/bin/uclient-fetch', 'x')) ? 'uclient-fetch' : 'wget';
}

// _dl_cmd(url, out, secs, progress_total, headers) → 拼下载命令(优先 curl,回落 uclient-fetch,再 BusyBox wget)。
// out 空串=输出到 stdout(读 body 用);非空=写入该文件。url/out 经 shell_quote(注入防线)。
// OWRT25 最小化镜像常无 curl,但有 uclient-fetch(HTTPS via libustream)——多下载器回落,
// 避免下载/检测功能在无 curl 系统上静默失效;不强加 curl 硬依赖(打包依赖留给用户决定)。
// 错误语义差异(uclient-fetch/wget 在 HTTP 错误时可能仍返 0)由下游校验(tar/ELF/version/JSON)兜底。
//
// secs>0 时保留墙钟上限(用于 API / 自动兜底);secs<=0 时手动下载不限总时长,由前端停止按钮取消。
// progress_total 非 null 时,包装下载器每秒写进度状态文件,供 LuCI 轮询展示速度/进度。
function _dl_cmd(url, out, secs, progress_total, headers) {
    let q = shell_quote(url);
    let to_file = (out != null && length(out) > 0);
    let bounded = (secs != null && secs > 0);
    let tool = _dl_tool();
    if (tool == 'curl') {
        // 不限时的手动下载:GitHub 会跳转到资产 CDN 再建一次连接,慢线路上连接 + 握手可能超过 20s,
        // 放宽到 60s 并重试 2 次;连续 120s 一个字节都收不到才判定卡死。
        let curl_to = bounded ? (' --max-time ' + secs)
                              : ' --connect-timeout 60 --retry 2 --speed-limit 1 --speed-time 120';
        let curl_headers = _download_headers(headers, 'curl');
        if (!to_file)
            return 'curl -fsSL' + curl_to + curl_headers + ' ' + q + ' 2>/dev/null';
        // -sS:不输出进度表(进度由包装层按文件大小计算),只留 `curl: (N) ...` 报错,供失败信息取用。
        let fetcher = 'curl -fsSL' + curl_to + curl_headers + ' -o ' + shell_quote(out) + ' ' + q + ' 2>&1';
        if (progress_total != null)
            return _progress_download_cmd(fetcher, out, secs, progress_total);
        return fetcher;
    }
    let fetch_headers = _download_headers(headers, 'fetch');
    // uclient-fetch 的 -T 只管连接/空闲超时，慢速持续输出时读 body 没有总时长，且它不响应
    // SIGTERM；读 body 的调用整体套墙钟（超时 kill -9）。
    if (!to_file)
        return _to(tool + ' -q -T ' + (bounded ? secs : 20) + fetch_headers + ' -O - ' + q + ' 2>/dev/null',
                   (bounded ? secs : 20) + 10);
    let fetcher = tool + ' -q -T ' + (bounded ? secs : 20) + fetch_headers + ' -O ' + shell_quote(out) + ' ' + q + ' 2>&1';
    if (progress_total != null)
        return _progress_download_cmd(fetcher, out, secs, progress_total);
    if (!bounded)
        return fetcher;
    return fetcher + ' & __dlp=$!; __i=0; ' +
           'while [ $__i -lt ' + secs + ' ] && kill -0 $__dlp 2>/dev/null; do sleep 1; __i=$((__i+1)); done; ' +
           'kill -0 $__dlp 2>/dev/null && kill -9 $__dlp 2>/dev/null; ' +
           'wait $__dlp 2>/dev/null; exit $?';
}

// _latest_version() → GitHub 最新稳定版 'X.Y.Z' | ''（网络失败/解析失败返 ''，不报错）。
// 经 _dl_cmd 取 GitHub releases/latest 的 tag_name 去前导 v；下载器自带超时,无需 timeout applet。
function _latest_release() {
    let fd = popen(_dl_cmd('https://api.github.com/repos/netbirdio/netbird/releases/latest', '', 15), 'r');
    if (!fd)
        return null;
    let raw = fd.read('all') || '';
    if (fd.close() != 0)
        return null;
    try {
        return json(raw);
    } catch (e) {
        return null;
    }
}

function _latest_version() {
    return _parse_version_output(_latest_release()?.tag_name || '');
}

// _semver_re — 版本号严格白名单（拼 URL/文件名前校验，杜绝注入）。
const _SEMVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+$/;
// _pkgver_re — luci-app-netbird 包版本白名单，形如 0.1.0-r2。
const _PKGVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+$/;
// _arch_re — netbird 发布架构白名单。
const _ARCH_RE = /^(amd64|arm64|386|armv6)$/;

// _popen_simple(cmd) → { code, out }：跑命令读全部输出（合并流），返回退出码 + 输出。
// 供 update_binary 内部各步骤用；cmd 必须由调用方保证安全（字面或已 shell_quote）。
function _popen_simple(cmd) {
    let fd = popen(cmd, 'r');
    if (fd == null)
        return { code: -1, out: 'popen failed' };
    let raw = fd.read('all') || '';
    let rc = fd.close();
    return { code: (rc == null ? -1 : rc), out: raw };
}

// _dl_sends_headers() → 当前下载器能否附加请求头(API asset 下载必须带 Accept 头)。
//   curl 恒可;uclient-fetch 到 24.10 才有 --header,22.03/23.05 自带版本遇到该参数会直接报用法错误、
//   整条下载失败,故按 --help 实测。
//   只缓存非 curl 下载器的 --help 探测结果,curl 每次按文件重新判断:rpcd 常驻进程里若把「没有 curl」
//   缓存下来,用户按提示装好 curl 后,首连自动下载和版本页提示要等 rpcd 重启才会认到。
let _dl_headers_ok = null;
function _dl_sends_headers() {
    let tool = _dl_tool();
    if (tool == 'curl')
        return true;
    if (_dl_headers_ok == null)
        _dl_headers_ok = index(_popen_simple(tool + ' --help 2>&1').out, '--header') >= 0;
    return _dl_headers_ok;
}

// _official_needs_curl() → 下载官方版前是否必须先装 curl。
//   只有 uclient-fetch 不能带请求头时才是:它只能走 github.com 直链,而 github.com 的响应带一行
//   4KB 以上的头,uclient-fetch 读到就停住直到超时。真正的 BusyBox wget 会读完并丢弃超长头行,
//   即使编译时没开长选项(--help 里没有 --header)也能走直链,不拦它。
function _official_needs_curl() {
    return _dl_tool() == 'uclient-fetch' && !_dl_sends_headers();
}

// _github_asset_api_url(ver, filename) → 该 release 资产的 API 下载地址 | ''。
//   下载器不能带请求头时返回 '',调用方回落 releases/download 直链。
function _github_asset_api_url(ver, filename) {
    if (!match(ver || '', _SEMVER_RE) || length(filename || '') == 0 || !_dl_sends_headers())
        return '';
    let api = 'https://api.github.com/repos/netbirdio/netbird/releases/tags/v' + ver;
    let r = _popen_simple(_dl_cmd(api, '', 15));
    if (r.code != 0 || length(r.out) == 0)
        return '';
    try {
        let js = json(r.out);
        for (let asset in (js.assets || [])) {
            if (asset.name == filename && asset.id != null)
                return 'https://api.github.com/repos/netbirdio/netbird/releases/assets/' + asset.id;
        }
    } catch (e) {
        return '';
    }
    return '';
}

// _daemon_running() → bool：daemon 是否仍在跑（procd 视角）。
// 走 probe_running_via_ubus（ubus call service list {"name":"netbird"} → instances[*].running），
// 与全局态判定同源。**不用 pgrep -f**：pgrep -f 会匹配到正在评估该命令的 shell 自身
// （其 cmdline 含 "netbird service run" 字面），导致永远误判 still-running。
function _daemon_running() {
    let r = probe_running_via_ubus();
    return !!(r != null && r.running);
}

// _wait_daemon_gone() → bool：stop 后轮询等 daemon 进程真正退出（释放二进制 inode），
// 上限 ~15s（15 × sleep 1）。返回 true=已退出可安全写入；false=超时仍在跑。
// BusyBox sleep 不接受小数秒，退避用整数 sleep 1。
function _wait_daemon_gone() {
    for (let i = 0; i < 15; i++) {
        if (!_daemon_running())
            return true;
        system('sleep 1');
    }
    return !_daemon_running();
}

// ── 二进制来源管理(release/opkg 共存 + symlink 切换)─────────────────────────────
// Package binaries are read-only. Only managed files may be staged.
const _NB_OPKG_BIN = '/usr/bin/netbird';        // opkg/daemon 规范路径(procd command 硬编码)
const _NB_REL_DIR  = '/usr/share/netbird/bin';  // release 持久存储目录
const _NB_REL_BIN  = '/usr/share/netbird/bin/netbird-release';
const _NB_OPKG_BAK = '/usr/share/netbird/bin/netbird-opkg';   // adopt 保留的 opkg 真二进制副本(切回 opkg 用,免 feed)
let _binary_space = loadfile(_LIB + '/binary_plan.uc')();

// _file_version(path) → 该二进制文件自身版本 'X.Y.Z'|''(直接 `<path> version`,不走 daemon)。
function _file_version(path) {
    if (path == null || !access(path, 'x'))
        return '';
    let base = shell_quote(path) + ' version 2>/dev/null';
    let cmd = _to(base);
    let r = _popen_simple(cmd);
    return r.code == 0 ? _parse_version_output(r.out) : '';
}

// _arch_emachine(arch) → 该 netbird arch 对应 ELF e_machine 值(校验下载包架构用)。
function _arch_emachine(arch) {
    let m = { 'amd64': 0x3e, 'arm64': 0xb7, '386': 0x03, 'armv6': 0x28 };
    return (arch != null && m[arch] != null) ? m[arch] : -1;
}

// _elf_machine(path) → 读 ELF 头返回 e_machine 整数;非 ELF/读失败返 -1。
// ucode fs.open 二进制安全读前 20 字节(/usr/bin/netbird e_machine=62 amd64 正确;
// BusyBox od 不支持 -tu1 -N,故用 ucode 读)。
function _elf_machine(path) {
    let fd = open(path, 'r');
    if (fd == null)
        return -1;
    let buf = fd.read(20);
    fd.close();
    if (buf == null || length(buf) < 20)
        return -1;
    // ELF magic 0x7F 'E' 'L' 'F'
    if (ord(substr(buf, 0, 1)) != 0x7f || substr(buf, 1, 3) != 'ELF')
        return -1;
    // EI_DATA(offset 5):2=大端,余小端。e_machine 为 offset 18 的 2 字节。
    let be = (ord(substr(buf, 5, 1)) == 2);
    let b18 = ord(substr(buf, 18, 1));
    let b19 = ord(substr(buf, 19, 1));
    return be ? ((b18 << 8) | b19) : ((b19 << 8) | b18);
}

// _elf_ident(path) → 'c<EI_CLASS>d<EI_DATA>'(字长 + 端序)|''(非 ELF/读失败)。e_machine 相同的
// 32/64 位或大/小端二进制(如 mips/mipsel)只比 e_machine 区分不出,需一并比较这两个字节。
function _elf_ident(path) {
    let fd = open(path, 'r');
    if (fd == null)
        return '';
    let buf = fd.read(6);
    fd.close();
    if (buf == null || length(buf) < 6 || ord(substr(buf, 0, 1)) != 0x7f || substr(buf, 1, 3) != 'ELF')
        return '';
    return sprintf('c%dd%d', ord(substr(buf, 4, 1)), ord(substr(buf, 5, 1)));
}

// _file_size_kb(path) → 文件大小 KB(向上取整);不存在/解析失败返 -1。
function _file_size_kb(path) {
    if (path == null || !access(path, 'f'))
        return -1;
    let r = _popen_simple('wc -c < ' + shell_quote(path) + ' 2>/dev/null');
    let n = trim(r.out);
    if (!match(n, /^[0-9]+$/))
        return -1;
    let bytes = int(n);
    return int((bytes + 1023) / 1024);
}

function _file_size_bytes(path) {
    if (path == null || !access(path, 'f'))
        return 0;
    let r = _popen_simple('wc -c < ' + shell_quote(path) + ' 2>/dev/null');
    let n = trim(r.out);
    return match(n, /^[0-9]+$/) ? int(n) : 0;
}

function _now_epoch() {
    let r = _popen_simple('date +%s 2>/dev/null');
    let n = trim(r.out);
    return match(n, /^[0-9]+$/) ? int(n) : 0;
}

function _http_content_length(url, headers) {
    if (!(access('/usr/bin/curl', 'x') || access('/bin/curl', 'x')))
        return 0;
    let r = _popen_simple('curl -fsIL --connect-timeout 10 --max-time 20' +
                          _download_headers(headers, 'curl') + ' ' + shell_quote(url) + ' 2>/dev/null');
    if (r.code != 0 || length(r.out) == 0)
        return 0;
    let out = 0;
    for (let ln in split(r.out, '\n')) {
        let mm = match(trim(ln), /^[Cc]ontent-[Ll]ength:\s*([0-9]+)/);
        if (mm)
            out = int(mm[1]);
    }
    return out;
}

function _progress_reset() {
    _popen_simple('rm -f ' + shell_quote(_NB_DL_STATUS) + ' ' + shell_quote(_NB_DL_CANCEL) + ' 2>/dev/null');
}

function _progress_status() {
    let r = _popen_simple('cat ' + shell_quote(_NB_DL_STATUS) + ' 2>/dev/null');
    let data = {
        active: false,
        phase: 'idle',
        message: '',
        downloaded: 0,
        total: 0,
        speed: 0,
        elapsed: 0,
        started: 0,
        updated: 0,
        pid: ''
    };
    for (let ln in split(r.out || '', '\n')) {
        let p = index(ln, '=');
        if (p <= 0)
            continue;
        let k = substr(ln, 0, p);
        let v = substr(ln, p + 1);
        if (k == 'phase' || k == 'message' || k == 'pid')
            data[k] = v;
        else if (k == 'downloaded' || k == 'total' || k == 'speed' || k == 'elapsed' || k == 'started' || k == 'updated')
            data[k] = match(v, /^[0-9]+$/) ? int(v) : 0;
    }
    data.active = (data.phase == 'preparing' || data.phase == 'downloading' ||
                   data.phase == 'verifying' || data.phase == 'extracting' ||
                   data.phase == 'installing' || data.phase == 'stopping');
    return data;
}

function _progress_phase(phase, message, path, total) {
    let now = _now_epoch();
    let prev = _progress_status();
    let started = prev.started > 0 ? prev.started : now;
    let downloaded = (path != null && length(path) > 0) ? _file_size_bytes(path) : prev.downloaded;
    if (downloaded < 0)
        downloaded = prev.downloaded;   // 下载包已在解压后删除(省 /tmp),沿用最后一次读数
    let elapsed = (now > started) ? (now - started) : 0;
    let speed = (elapsed > 0 && downloaded > 0) ? int(downloaded / elapsed) : prev.speed;
    let t = (total != null && total > 0) ? total : prev.total;

    let lines = [
        'phase=' + phase,
        'message=' + message,
        'downloaded=' + downloaded,
        'total=' + t,
        'speed=' + speed,
        'elapsed=' + elapsed,
        'started=' + started,
        'updated=' + now,
        'pid='
    ];
    let cmd = ': > ' + shell_quote(_NB_DL_STATUS);
    for (let ln in lines)
        cmd += '; printf "%s\\n" ' + shell_quote(ln) + ' >> ' + shell_quote(_NB_DL_STATUS);
    _popen_simple(cmd + ' 2>/dev/null');
}

function _progress_canceled() {
    return access(_NB_DL_CANCEL, 'f');
}

function _do_get_binary_update_progress(req) {
    let st = _progress_status();
    if (st.active) {
        let wpid = _read_small_text(_NB_DL_WORKER_PID);
        if (length(wpid) > 0 && !_pid_runs(wpid, 'ucode')) {
            // worker 已不在(OOM/崩溃/被停止):中间态永远不会再更新,改为终态让前端结束等待。
            if (st.phase == 'stopping')
                _progress_phase('canceled', 'Download stopped.', '', st.total);
            else
                _progress_phase('failed', 'The download worker stopped unexpectedly. Try again.', '', st.total);
            unlink(_NB_DL_WORKER_PID);
            st = _progress_status();
        }
    }
    return ok(st);
}

function _do_cancel_binary_update(req) {
    let st = _progress_status();
    if (!st.active)
        return ok(st);
    _popen_simple('touch ' + shell_quote(_NB_DL_CANCEL) + ' 2>/dev/null');
    // worker 会在阶段之间检查取消标记;只在核实 PID 仍是下载 worker 时才强杀,避免误伤复用了该 PID 的进程。
    let wpid = _read_small_text(_NB_DL_WORKER_PID);
    if (_pid_runs(wpid, 'ucode'))
        _popen_simple('kill -9 ' + wpid + ' 2>/dev/null');
    _progress_phase('stopping', 'Stopping download...', '', st.total);
    return ok(_progress_status());
}

function _do_start_binary_update(req) {
    let st = _progress_status();
    if (st.active || (access(_NB_BINOP_LOCK, 'f') && !_binop_lock_stale()))
        return err(CODE.INSTALL_FAILED, 'Another binary operation is in progress; please wait and try again.');

    let a = (req != null && req.args != null) ? req.args : (req || {});
    let args = {
        url: (type(a.url) == 'string') ? a.url : '',
        checksum: (type(a.checksum) == 'string') ? a.checksum : '',
        dl_timeout: 0
    };
    _progress_reset();
    _progress_phase('preparing', 'Preparing download...', '', 0);

    let expr =
        'let mod = loadfile("/usr/share/rpcd/ucode/netbird.uc")(); ' +
        'let svc = mod["luci.netbird"]; ' +
        'let r = svc.update_binary.call({ args: ' + sprintf('%J', args) + ' }); ' +
        'print(sprintf("%J\\n", r));';
    let cmd = 'NBLIB=' + shell_quote(_LIB) + ' ucode -e ' + shell_quote(expr) +
              ' > ' + shell_quote(_NB_DL_WORKER_LOG) + ' 2>&1 & echo $!';
    let r = _popen_simple(cmd);
    let pid = trim(r.out);
    if (!match(pid, /^[0-9]+$/)) {
        _progress_phase('failed', 'Could not start the download worker.', '', 0);
        return err(CODE.INSTALL_FAILED, 'Could not start the download worker.');
    }
    let pfd = open(_NB_DL_WORKER_PID, 'w');
    if (pfd != null) {
        pfd.write(pid);
        pfd.close();
    }
    return ok({ started: true, pid: int(pid) });
}

function _active_binary_path() {
    return _paths.selected_path();
}

function _active_source(path) {
    path = path || resolve_netbird_bin();
    if (!path) return '';
    if (path == _NB_REL_BIN) return 'release';
    return _paths.service_name(path) == 'netbird' ? 'opkg' : 'custom';
}

// _uci_binary(field, dflt) → 读 netbird_bin.binary.<field>(独立配置文件);缺省回 dflt。
function _uci_binary(field, dflt) {
    let c = uci.cursor();
    let v = c.get('netbird_bin', 'binary', field);
    return (v != null && v !== '') ? v : dflt;
}

// _pkg_mgr() → 'apk' | 'opkg':探测系统包管理器,决定 feed 查询/获取走哪套命令。
// OWRT25 起 apk(Alpine apk-tools)取代 opkg,且 apk 系统不再带 opkg → /usr/bin/apk 存在即判 apk;
// 否则 opkg(≤24.10)。来源用户态值/常量仍叫 "opkg"(语义=「系统软件源」),命令由本函数分流。
function _pkg_mgr() {
    return access('/usr/bin/apk', 'x') ? 'apk' : 'opkg';
}

const _NB_LUCI_FEED_ROOT = 'https://luci-app-netbird.okk.sh';

function _openwrt_release_string() {
    let fd = open('/etc/openwrt_release', 'r');
    if (fd == null)
        return '';
    let raw = fd.read('all') || '';
    fd.close();
    let m = match(raw, /DISTRIB_RELEASE=['"]?([^'"\n]+)/);
    return m ? m[1] : '';
}

function _openwrt_series() {
    let rel = _openwrt_release_string();
    // 22.03 / 23.05(均 opkg)与 24.10 共用 ipk 软件源:包 PKGARCH:=all 且运行依赖
    // (rpcd-mod-ucode/ucode/conntrack/netbird)在两者官方源齐备,直接映射同系列。
    // 22.03 是能运行本应用的最老系列——它是第一个带 ucode / rpcd-mod-ucode 的版本。
    // 注意旧系列官方源的 netbird 较旧(23.05 为 0.24.x、22.03 为 0.17.x,无 networks 子命令):
    // 基础连接/状态可用,exit node 需在「版本」页切换到官方 release 二进制(≥0.35)。
    // 版本串只取 `NN.MM` 前缀映射系列,后缀一概不管:分支 snapshot(如 GL.iNet 4.x
    // 固件自报的 `23.05-SNAPSHOT`)、rc 与正式版同分支同依赖,按同系列处理。
    // 安装脚本 feed.sh 的子串匹配本就接受这些形态,此处与其对齐。
    let m = match(rel, /^([0-9]+\.[0-9]+)/);
    if (m) {
        let series = m[1];
        if (series == '22.03' || series == '23.05' || series == '24.10')
            return '24.10';
        if (series == '25.12')
            return '25.12';
        return '';
    }
    // 主干 SNAPSHOT(无数字前缀):apk 系与 25.12 源同构,可用;opkg 系主干 snapshot
    // 属远古形态,依赖面未知,保持不支持(与 feed.sh 行为一致)。
    if (match(rel, /SNAPSHOT/))
        return _pkg_mgr() == 'apk' ? '25.12' : '';
    if (length(rel) == 0)
        return _pkg_mgr() == 'apk' ? '25.12' : '24.10';
    return '';
}

function _luci_feed_spec() {
    let series = _openwrt_series();
    if (series == '24.10')
        return { ok: true, series: series, feed_url: _NB_LUCI_FEED_ROOT + '/openwrt-24.10/all/netbird/', pkg_ext: 'ipk' };
    if (series == '25.12')
        return { ok: true, series: series, feed_url: _NB_LUCI_FEED_ROOT + '/openwrt-25.12/all/netbird/', pkg_ext: 'apk' };
    return { ok: false, series: '', feed_url: '', pkg_ext: '', message: 'Unsupported OpenWrt release: ' + (_openwrt_release_string() || 'unknown') };
}

function _pkgver_parts(v) {
    let m = match(v || '', /^([0-9]+)\.([0-9]+)\.([0-9]+)-r([0-9]+)$/);
    if (!m)
        return [];
    return [ int(m[1]), int(m[2]), int(m[3]), int(m[4]) ];
}

function _pkgver_cmp(a, b) {
    let aa = _pkgver_parts(a);
    let bb = _pkgver_parts(b);
    if (length(aa) != 4 || length(bb) != 4)
        return (a == b) ? 0 : (length(a || '') == 0 ? -1 : 0);
    for (let i = 0; i < 4; i++) {
        if (aa[i] < bb[i])
            return -1;
        if (aa[i] > bb[i])
            return 1;
    }
    return 0;
}

function _luci_pkg_filename(pkg, ver, ext) {
    if (!match(ver || '', _PKGVER_RE))
        return '';
    if (ext == 'ipk')
        return pkg + '_' + ver + '_all.ipk';
    if (ext == 'apk')
        return pkg + '-' + ver + '.apk';
    return '';
}

// _luci_i18n_installed() → 系统是否已装 luci-i18n-netbird-zh-cn(中文语言包)。
// 更新器据此决定是否连带升级语言包:已装才升(i18n 子包版本跟随主包,升级刷新 .lmo),
// 未装绝不引入——语言包装不装是用户在安装入口的选择(install.sh 不带 / install-zh.sh 带),
// 更新不得改变它;无条件安装会把中文重新注册进 LuCI 语言列表(zh 包 uci-defaults),#3。
// 查询只读本地包数据库,不联网;查询失败按未装处理(宁可跳过 i18n 升级,不误引入)。
function _luci_i18n_installed() {
    if (_pkg_mgr() == 'apk') {
        let r = _popen_simple('apk list --installed luci-i18n-netbird-zh-cn 2>/dev/null');
        return match(r.out || '', /(^|\n)luci-i18n-netbird-zh-cn-[0-9]/) != null;
    }
    let r = _popen_simple('opkg list-installed luci-i18n-netbird-zh-cn 2>/dev/null');
    return match(r.out || '', /(^|\n)luci-i18n-netbird-zh-cn\s+-\s+/) != null;
}

function _luci_app_update_info() {
    let spec = _luci_feed_spec();
    let local = get_opkg_versions().luci_app_netbird || '';
    let base = {
        local_version: local,
        latest_version: '',
        update_available: false,
        series: spec.series || '',
        feed_url: spec.feed_url || '',
        pkg_ext: spec.pkg_ext || '',
        main_package: '',
        i18n_package: '',
        pkg_mgr: _pkg_mgr()
    };
    if (!spec.ok)
        return { ok: false, code: CODE.INVALID_INPUT, message: spec.message, data: base };

    let r = _popen_simple(_dl_cmd(spec.feed_url + 'index.json', '', 20));
    if (r.code != 0 || length(r.out) == 0)
        return { ok: false, code: CODE.DOWNLOAD_FAILED, message: 'Could not fetch luci-app-netbird package index.', data: base };

    let idx;
    try {
        idx = json(r.out);
    } catch (e) {
        return { ok: false, code: CODE.PARSE_ERROR, message: 'Could not parse luci-app-netbird package index.', data: base };
    }
    let pkgs = (idx != null && idx.packages != null) ? idx.packages : {};
    let latest = pkgs['luci-app-netbird'] || '';
    let i18n = pkgs['luci-i18n-netbird-zh-cn'] || latest;
    if (!match(latest, _PKGVER_RE))
        return { ok: false, code: CODE.PARSE_ERROR, message: 'The package index does not contain a valid luci-app-netbird version.', data: base };

    base.latest_version = latest;
    base.update_available = (_pkgver_cmp(local, latest) < 0);
    base.main_package = _luci_pkg_filename('luci-app-netbird', latest, spec.pkg_ext);
    base.i18n_package = (_luci_i18n_installed() && match(i18n || '', _PKGVER_RE)) ? _luci_pkg_filename('luci-i18n-netbird-zh-cn', i18n, spec.pkg_ext) : '';
    return { ok: true, data: base };
}

function _do_check_luci_app_update(req) {
    let info = _luci_app_update_info();
    if (info.ok)
        return ok(info.data);
    return err(info.code, info.message);
}

function _do_update_luci_app(req) {
    let info = _luci_app_update_info();
    if (!info.ok)
        return err(info.code, info.message);
    let d = info.data;
    if (!d.update_available)
        return err(CODE.INVALID_INPUT, 'luci-app-netbird is already up to date.');
    if (length(d.main_package) == 0)
        return err(CODE.PARSE_ERROR, 'Could not determine luci-app-netbird package filename.');

    let mk = _popen_simple('mktemp -d /tmp/nb-luci-update.XXXXXX 2>/dev/null');
    let work = trim(mk.out);
    if (mk.code != 0 || length(work) == 0)
        work = '/tmp/nb-luci-update';
    _popen_simple('rm -rf ' + shell_quote(work) + ' 2>/dev/null && mkdir -p ' + shell_quote(work));

    let cleanup = function() { _popen_simple('rm -rf ' + shell_quote(work) + ' 2>/dev/null'); };
    let main_path = work + '/' + d.main_package;
    let main_dl = _popen_simple(_dl_cmd(d.feed_url + d.main_package, main_path, 120));
    if (main_dl.code != 0 || _file_size_kb(main_path) < 1) {
        cleanup();
        return err(CODE.DOWNLOAD_FAILED, 'Failed to download luci-app-netbird package: ' + substr(trim(main_dl.out), 0, 200));
    }

    let paths = [ main_path ];
    if (length(d.i18n_package) > 0) {
        let i18n_path = work + '/' + d.i18n_package;
        let i18n_dl = _popen_simple(_dl_cmd(d.feed_url + d.i18n_package, i18n_path, 120));
        if (i18n_dl.code != 0 || _file_size_kb(i18n_path) < 1) {
            cleanup();
            return err(CODE.DOWNLOAD_FAILED, 'Failed to download luci-app-netbird translation package: ' + substr(trim(i18n_dl.out), 0, 200));
        }
        push(paths, i18n_path);
    }

    let args = '';
    for (let p in paths)
        args += ' ' + shell_quote(p);
    let cmd;
    if (d.pkg_mgr == 'apk')
        cmd = 'apk add --allow-untrusted --upgrade' + args + ' 2>&1';
    else
        cmd = 'opkg install' + args + ' 2>&1';

    let inst = _popen_simple(cmd);
    cleanup();
    if (inst.code != 0)
        return err(CODE.INSTALL_FAILED, 'Failed to install luci-app-netbird package: ' + substr(trim(inst.out), 0, 300));

    let after = get_opkg_versions().luci_app_netbird || '';
    return ok({
        from: d.local_version,
        to: after || d.latest_version,
        latest_version: d.latest_version,
        feed_url: d.feed_url,
        pkg_mgr: d.pkg_mgr
    });
}

// _native_emachine() → 本机原生 ELF e_machine(读常驻原生可执行);全失败返 -1。
// 用途:校验 feed 取得的二进制架构。feed 包按本机架构分发,以「本机原生 ELF」为基准比对,
// 使 feed 路径天然支持任意架构(mips/mipsel/riscv64 …),不被 netbird release 仅 4 架构
// (amd64/arm64/386/armv6)的白名单卡死(多架构关键)。amd64 机上等同 0x3e,行为不变。
function _native_emachine() {
    for (let ref in ['/bin/busybox', '/bin/sh', '/sbin/init', '/usr/bin/ucode']) {
        let em = _elf_machine(ref);
        if (em > 0)
            return em;
    }
    return -1;
}

// _native_elf_ident() → 本机用户态 ELF 的字长 + 端序标识(同 _native_emachine 的取样文件);取不到返 ''。
function _native_elf_ident() {
    for (let ref in ['/bin/busybox', '/bin/sh', '/sbin/init', '/usr/bin/ucode']) {
        let id = _elf_ident(ref);
        if (length(id) > 0)
            return id;
    }
    return '';
}

// _opkg_upgradable_netbird() → 系统软件源里 netbird 可升级到的版本 'X.Y.Z'|''(用缓存列表,不联网)。
// 命令按 _pkg_mgr() 分流(opkg list-upgradable / apk version)。
function _opkg_upgradable_netbird() {
    if (_pkg_mgr() == 'apk') {
        // apk version:两列 "Installed  <  Available";netbird 行 "netbird-<cur>  < <new>"。
        let r = _popen_simple('apk version 2>/dev/null'); // shell-audit-ok: 纯字面常量
        if (length(r.out) == 0)
            return '';
        let mm = match(r.out, /(^|\n)netbird-\S+\s+<\s+(\S+)/);
        return mm ? _parse_version_output(mm[2]) : '';
    }
    let r = _popen_simple('opkg list-upgradable 2>/dev/null'); // shell-audit-ok: 纯字面常量
    if (r.code != 0 || length(r.out) == 0)
        return '';
    // 行格式:"netbird - <cur> - <new>"
    let mm = match(r.out, /(^|\n)netbird\s+-\s+\S+\s+-\s+(\S+)/);
    return mm ? _parse_version_output(mm[2]) : '';
}

// ── 自定义多版本 + opkg feed 自动获取 helper(均在 _do_* 之前,因 ucode 不 hoist)──────────────

// _custom_version_path(ver) → 自定义下载版本存储路径 netbird-v<ver>(ver 须先 _sanitize_version)。
function _custom_version_path(ver) {
    return _NB_REL_DIR + '/netbird-v' + ver;
}

// _sanitize_version(v) → 仅允许 [0-9.] 的版本串(防文件名注入);非法/非串返 ''。
function _sanitize_version(v) {
    if (type(v) != 'string')
        return '';
    let t = trim(v);
    return match(t, /^[0-9]+(\.[0-9]+)*$/) ? t : '';
}

function _volume(path) {
    while (path != '/' && stat(path) == null)
        path = binary_fs.dirname(path);
    let st = stat(path);
    if (!st)
        return null;
    let physical = binary_fs.realpath(path) || path;
    let filesystem = '', longest = 0;
    for (let line in split(binary_fs.readfile('/proc/self/mountinfo') || '', '\n')) {
        let fields = split(line, ' ');
        let mount = fields[4] || '';
        let sep = index(fields, '-');
        if (sep < 0 || !(physical == mount || mount == '/' || index(physical, mount + '/') == 0))
            continue;
        if (length(mount) >= longest) {
            longest = length(mount);
            filesystem = fields[sep + 1];
        }
    }
    let mem = match(binary_fs.readfile('/proc/meminfo') || '', /(^|\n)MemAvailable:\s+([0-9]+)/);
    let df = _popen_simple('df -k ' + shell_quote(path) + ' 2>/dev/null');
    let lines = split(trim(df.out), '\n');
    let fields = split(trim(lines[-1] || ''), /\s+/);
    let free = fields[length(fields) - 3];
    return {
        id: sprintf('%d:%d', st.dev.major, st.dev.minor),
        path, filesystem, available: df.code == 0 && match(free || '', /^[0-9]+$/) ? int(free) * 1024 : null,
        memory: filesystem == 'tmpfs' || filesystem == 'ramfs' || !filesystem,
        ram: mem ? int(mem[2]) * 1024 : null
    };
}

function _same_inode(a, b) {
    let x = a ? stat(a) : null, y = b ? stat(b) : null;
    return !!(x && y && x.inode == y.inode && x.dev.major == y.dev.major && x.dev.minor == y.dev.minor);
}

function _local_daemon(probe) {
    probe = probe || probe_running_via_ubus();
    if (!probe || probe.error)
        return '';
    if (!probe.running)
        return null;
    let pid = 0;
    for (let instance in probe.instances) {
        if (instance?.running) {
            if (pid || int(instance.pid || 0) <= 0)
                return '';
            pid = int(instance.pid);
        }
    }
    return pid ? '/proc/' + pid + '/exe' : '';
}

function _package_owns(path) {
    let manager = _pkg_mgr();
    let result = _popen_simple((manager == 'apk' ? 'apk info -L netbird' : 'opkg files netbird') + ' 2>/dev/null');
    return result.code == 0 && (index(split(result.out, '\n'), path) >= 0 ||
                               index(split(result.out, '\n'), substr(path, 1)) >= 0);
}

function _safe_binary_path(path) {
    let info = path ? binary_fs.lstat(path) : null;
    return !!(info && info.type == 'file' && info.uid == 0 && !info.perm.group_write && !info.perm.other_write &&
        access(path, 'x'));
}

function _valid_local_elf(path) {
    if (!_safe_binary_path(path))
        return false;
    let machine = _native_emachine();
    if (machine < 0)
        machine = _arch_emachine(_detect_arch().arch);
    return machine > 0 && _elf_machine(path) == machine && _elf_ident(path) == _native_elf_ident();
}

function _binary_digest(path, cache) {
    if (cache && cache.digests[path] != null)
        return cache.digests[path];
    let result = _popen_simple('sha256sum ' + shell_quote(path) + ' 2>/dev/null');
    let m = match(result.out, /^([a-fA-F0-9]{64})\s/);
    let digest = result.code == 0 && m ? lc(m[1]) : '';
    if (cache)
        cache.digests[path] = digest;
    return digest;
}

function _managed_target(path) {
    return path == _NB_REL_BIN || path == _NB_OPKG_BAK ||
        (binary_fs.dirname(path) == _NB_REL_DIR && !!match(binary_fs.basename(path), /^netbird-v[0-9]+(\.[0-9]+)+$/));
}

function _write_private(path, value) {
    let fd = open(path, 'wx', 0600);
    if (!fd)
        return false;
    let bytes = fd.write(value);
    let closed = fd.close();
    return bytes == length(value) && closed;
}

function _proof_path(path) {
    return path == _NB_OPKG_BIN ? _NB_REL_DIR + '/package-current.sha256' : path + '.sha256';
}

function _proof(path) {
    if (path != _NB_OPKG_BIN && !_managed_target(path))
        return '';
    let proof = _proof_path(path);
    let file = binary_fs.lstat(proof);
    if (!file || file.type != 'file' || file.uid != 0 || file.perm.group_write || file.perm.other_write)
        return '';
    let hash = _read_small_text(proof);
    return match(hash, /^[a-f0-9]{64}$/) ? hash : '';
}

function _check_binary_trust(path, supplied, cache) {
    if (!path || !_valid_local_elf(path))
        return false;
    if (path == '/rom' + _NB_OPKG_BIN)
        return true;
    if (supplied)
        return _binary_digest(path, cache) == supplied;
    let hash = _proof(path);
    if (hash && _binary_digest(path, cache) == hash)
        return true;
    if (path != _NB_OPKG_BIN || !_package_owns(path))
        return false;
    let rom = '/rom' + path;
    let original = _valid_local_elf(rom) ? _binary_digest(rom, cache) : '';
    if (original && _binary_digest(path, cache) == original)
        return true;
    if (_pkg_mgr() == 'apk') {
        let audit = _popen_simple('apk audit --system /usr/bin/ 2>/dev/null');
        return audit.code == 0 && !match(audit.out, /(^|\n)[^\n]*usr\/bin\/netbird\s*(\n|$)/);
    }
    // opkg can report ownership even when a manual update overwrote the file.
    let sums = binary_fs.readfile('/usr/lib/opkg/info/netbird.md5sums', 65536) || '';
    let expected = match(sums, /(^|\n)([a-fA-F0-9]{32})[ 	]+(\.\/|\/)?usr\/bin\/netbird(\n|$)/);
    if (!expected)
        return false;
    let actual = _popen_simple('md5sum ' + shell_quote(path) + ' 2>/dev/null');
    return actual.code == 0 && lc(substr(actual.out, 0, 32)) == lc(expected[2]);
}

// Only read-only binary info shares a cache. Mutating operations recheck
// the file under their existing lock. A supplied hash is a distinct proof.
function _trusted_binary(path, supplied, cache) {
    if (!cache || !path)
        return _check_binary_trust(path, supplied, cache);
    let key = sprintf('%J', [path, supplied || '']);
    if (cache.trust[key] == null)
        cache.trust[key] = _check_binary_trust(path, supplied, cache);
    return cache.trust[key];
}

function _management_plan(req, prepare) {
    let c = uci.cursor(), a = req.args, dev = _nb_interface_name();
    let reason = null;
    if (binary_fs.lstat(_NB_JOURNAL) || binary_fs.lstat(_NB_BINOP_LOCK))
        reason = 'pending';
    else if (a.mode == 'management_only') {
        let path = _paths.selected_path(), probe = probe_running_via_ubus();
        if (!path || !probe.running || probe.error || probe.conflict ||
            probe.name != _paths.service_name(path) || !_same_inode(_local_daemon(probe), path) ||
            !_trusted_binary(path, null, null))
            reason = 'provider';
    }
    try { return ok(_fw_policy.plan(c, dev, a, prepare, reason)); }
    catch (e) { return err(CODE.INVALID_INPUT, 'Invalid firewall policy or unavailable storage.'); }
}

// The experimental Anapa package owned both the launcher and its link.
// An identical link alone does not grant permission to manage its service.
function _legacy_provider() {
    if (binary_fs.readlink(_NB_OPKG_BIN) != _NB_REL_BIN)
        return false;
    let cmd = _pkg_mgr() == 'apk' ? 'apk info -L netbird-release-init' : 'opkg files netbird-release-init';
    let files = _popen_simple(cmd + ' 2>/dev/null');
    return files.code == 0 && !!match(files.out, /(^|\n)\/?usr\/bin\/netbird(\n|$)/) &&
        !!match(files.out, /(^|\n)\/?etc\/init\.d\/netbird(\n|$)/);
}

function _binary_autostart(path) {
    let links = lsdir('/etc/rc.d');
    if (!links)
        return null;
    for (let name in links)
        if (match(name, /^S[0-9][0-9]/) && substr(name, 3) == _paths.service_name(path || _paths.selected_path()))
            return true;
    return false;
}

function _compatible_binary_service(source) {
    if (source != 'opkg')
        return access('/etc/init.d/netbird-managed', 'x');
    let path = '/etc/init.d/netbird';
    let body = access(path, 'x') ? binary_fs.readfile(path, 8192) : null;
    return !!(body && index(body, _NB_OPKG_BIN) >= 0);
}

// apk audit may omit protected /etc files. Match the installed manifest
// before offering to invoke the package launcher during conflict recovery.
function _stock_launcher_verified() {
    let path = '/etc/init.d/netbird';
    if (_pkg_mgr() != 'apk' || binary_fs.lstat(path)?.type != 'file' ||
        !_compatible_binary_service('opkg'))
        return false;
    let manifest = _popen_simple('apk manifest netbird 2>/dev/null');
    let m = match(manifest.out, /(^|\n)sha256(-160)?:([a-f0-9]+)\s+\/?etc\/init\.d\/netbird(\n|$)/);
    return manifest.code == 0 && m && length(m[3]) == (m[2] ? 40 : 64) &&
        substr(_binary_digest(path), 0, length(m[3])) == m[3];
}

function _binary_entry(cache) {
    let node = binary_fs.lstat(_NB_OPKG_BIN), link = node?.type == 'link' ? binary_fs.readlink(_NB_OPKG_BIN) : null;
    let target = _paths.selected_path();
    if (target && _managed_target(target) && !_trusted_binary(target, null, cache))
        target = null;
    let probe = probe_running_via_ubus();
    let process = _local_daemon(probe);
    let owned_link = link == _NB_REL_BIN && _legacy_provider();
    let legacy = owned_link && ((probe.running && probe.name == 'netbird') ||
        (!probe.running && (!target || target == _NB_REL_BIN && _uci_binary('binary_source', '') != 'release')));
    if (legacy)
        target = _NB_OPKG_BIN;
    let managed = owned_link || !node || (node.type == 'file' && _package_owns(_NB_OPKG_BIN));
    let state = link && !owned_link ? (binary_fs.realpath(_NB_OPKG_BIN) ? 'unknown' : 'broken_link') :
        !managed ? 'unknown' : target ? 'stopped' : 'missing';
    if (process != null) {
        if (!process || probe.conflict || probe.name != _paths.service_name(target) || !_same_inode(process, target)) {
            managed = false;
            state = 'conflict';
        } else if (managed) {
            state = 'running';
        }
    }
    // External apk installations enable the stock service independently of LuCI.
    // Require two known launchers and either a verified daemon or confirmed inactivity.
    let repair = target == _NB_REL_BIN && _uci_binary('binary_source', '') == 'release' &&
        node?.type == 'file' && !probe.error && !probe.conflict &&
        (state == 'stopped' || state == 'running' || (probe.name == 'netbird' && _same_inode(process, _NB_OPKG_BIN))) &&
        _binary_autostart(_NB_OPKG_BIN) && _binary_autostart(_NB_REL_BIN) &&
        _package_owns(_NB_OPKG_BIN) && _package_owns('/etc/init.d/netbird') &&
        _stock_launcher_verified() && _trusted_binary(_NB_OPKG_BIN, null, cache);
    return { node, link, target, managed, process, state, legacy, owned_link, repair: !!repair };
}

function _feed_target(entry, cache) {
    return !entry.link && _trusted_binary(_NB_OPKG_BIN, null, cache) ? _NB_OPKG_BIN : null;
}

// A file on OverlayFS may live in the lower layer even when stat reports the
// overlay device. Only plain filesystems can promise a data-free hardlink.
function _snapshot_plan(path, cache) {
    let node = binary_fs.lstat(path);
    if (!node || node.type == 'link')
        return { method: 'link', bytes: 0 };
    let volume = _volume(binary_fs.dirname(path));
    let dev = sprintf('%d:%d', node.dev.major, node.dev.minor);
    let linked = volume?.id == dev && match(volume.filesystem, /^(ext[234]|f2fs|ubifs|tmpfs|xfs|btrfs)$/);
    return { method: linked ? 'link' : 'copy', bytes: linked ? 0 : node.size };
}

function _binary_plan(action, target, archive, bytes, rollback, reason, snapshot) {
    let stages = [];
    if (action == 'download' || action == 'replace') {
        if (archive !== 0)
            push(stages, { volume: _volume('/tmp'), bytes: archive });
        push(stages, { volume: _volume(binary_fs.dirname(target)), bytes });
    } else if (action == 'reuse') {
        push(stages, { volume: _volume(_NB_REL_DIR), bytes: 4096 });
    }
    if (snapshot) {
        push(stages, { volume: _volume(binary_fs.dirname(target)), bytes: snapshot });
    }
    return _binary_space.calculate(action, stages, rollback, reason);
}

function _source_plan(source, version, entry, supplied, cache) {
    let path = source == 'release' ? _NB_REL_BIN :
        source == 'custom' && version ? _custom_version_path(version) :
        source == 'opkg' ? (!entry.link && supplied && entry.node?.type == 'file' && entry.managed ?
            _NB_OPKG_BIN : _feed_target(entry, cache)) : null;
    let repair = source == 'release' && entry.repair;
    if (repair && entry.state == 'conflict')
        entry = { ...entry, managed: true, target: _NB_OPKG_BIN };
    let current = entry.target == path && path && _same_inode(entry.target, path) &&
        (entry.process == null || _same_inode(entry.process, path));
    let trusted = _trusted_binary(path, supplied, cache);
    let previous_ok = entry.legacy ? (path == _NB_REL_BIN && trusted) : _trusted_binary(entry.target, null, cache);
    let rollback = entry.process == null || (!!entry.process && previous_ok && _same_inode(entry.process, entry.target));
    let why = entry.legacy && source != 'release' ? 'path_not_managed' :
        !_compatible_binary_service(source) ? 'service_missing' :
        !entry.managed ? 'path_not_managed' :
        !path || !binary_fs.lstat(path) ? (source == 'opkg' ? 'package_reinstall' : 'download_required') :
        !trusted ? 'unverified_binary' :
        !current && (!rollback || (entry.node?.type == 'file' && !_trusted_binary(entry.target, null, cache))) ?
            'rollback_unavailable' : null;
    let action = current ? 'noop' : why == 'package_reinstall' || why == 'service_missing' ? 'package' : 'reuse';
    let plan = _binary_plan(action, _NB_REL_BIN, 0, 0, rollback, why, 0);
    plan.repair = repair;
    return { plan, path, current, trusted, entry };
}

// _feed_lists_loaded() → 软件包列表是否已加载。opkg 的列表在 tmpfs(默认 /var/opkg-lists),重启后为空,
// 此时「源里查不到 netbird」并不代表源不提供,前端据此提示先更新列表。apk 视为已加载。
function _feed_lists_loaded() {
    if (_pkg_mgr() == 'apk')
        return true;
    let dir = '/var/opkg-lists';
    let fd = open('/etc/opkg.conf', 'r');
    if (fd != null) {
        let conf = fd.read('all') || '';
        fd.close();
        let m = match(conf, /(^|\n)lists_dir\s+\S+\s+(\S+)/);
        if (m)
            dir = m[2];
    }
    let ents = lsdir(dir);
    return (ents != null && length(ents) > 0);
}

// _list_custom_versions() → 已下载的自定义版本 [{version, path}](扫 netbird-v*;无则空数组)。
function _list_custom_versions(cache) {
    let r = _popen_simple('ls -1 ' + shell_quote(_NB_REL_DIR) + '/netbird-v* 2>/dev/null || true');
    let out = [];
    for (let ln in split(trim(r.out), '\n')) {
        ln = trim(ln);
        if (length(ln) == 0)
            continue;
        let parts = split(ln, '/');
        let base = parts[length(parts) - 1];
        let vm = match(base, /^netbird-v(.+)$/);
        // 只列**可执行且能自报版本**的完整文件:下载/解压半途失败留下的残片不是「已下载版本」,
        // 否则会以幽灵版本出现在列表、切换时却报 not downloaded(已知 bug)。
        if (vm && _trusted_binary(ln, null, cache))
            push(out, { version: vm[1], path: ln });
    }
    return out;
}

// _do_get_binary_info(req) — 二进制来源概览(纯读,任何态 ok:true)。
// 默认只回本地信息(不联网);args.check_remote=true 才拉 GitHub latest + opkg upgradable(「检测更新」按钮,避限流)。
function _do_get_binary_info(req) {
    let a = (req != null && req.args != null) ? req.args : (req || {});
    let check_remote = !!a.check_remote;

    let det = _detect_arch();
    let latest = '', archive_bytes = null, opkg_upgradable = '';
    if (check_remote) {
        let release = _latest_release();
        latest = _parse_version_output(release?.tag_name || '');
        let name = 'netbird_' + latest + '_linux_' + det.arch + '.tar.gz';
        for (let asset in release?.assets || []) {
            if (asset.name == name && int(asset.size) > 0) {
                archive_bytes = int(asset.size);
                break;
            }
        }
        opkg_upgradable = _opkg_upgradable_netbird();
    }
    // Start the local inspection after network queries finish.
    let cache = { trust: {}, digests: {} };
    let opkg = get_opkg_versions();
    let entry = _binary_entry(cache);
    let active = entry.legacy ? '' : entry.managed && entry.target ? _active_source(entry.target) : '';
    let active_bin = entry.target;

    let rel_installed = _trusted_binary(_NB_REL_BIN, null, cache);
    let rel_version = rel_installed ? _file_version(_NB_REL_BIN) : '';
    let running = (entry.process != null && _same_inode(entry.process, entry.target) && _trusted_binary(entry.target, null, cache)) ?
        _running_version(entry.target) : '';

    // 自定义已下载版本列表(标记 active 版本)
    let custom_out = [];
    let active_custom_version = '';
    for (let cv in _list_custom_versions(cache)) {
        let is_act = (active == 'custom' && active_bin == cv.path);
        if (is_act)
            active_custom_version = cv.version;
        push(custom_out, { version: cv.version, path: cv.path, active: is_act });
    }

    let opkg_copy = _trusted_binary(_NB_OPKG_BAK, null, cache);

    let update_available = (length(latest) > 0 && latest != rel_version);
    let installed = binary_fs.lstat(_NB_REL_BIN) != null;

    let rollback = entry.process == null || (!!entry.process && _trusted_binary(entry.target, null, cache));
    let blocked = !entry.managed ? 'path_not_managed' : null;
    let snapshot = _snapshot_plan(_NB_REL_BIN, cache).bytes;
    let download = _binary_plan(installed ? 'replace' : 'download', _NB_REL_BIN, archive_bytes, null,
        rollback, blocked, snapshot);
    let local_size = rel_installed ? _file_size_bytes(_NB_REL_BIN) :
        _trusted_binary(entry.target, null, cache) ? _file_size_bytes(entry.target) : null;
    download.archive_bytes = archive_bytes;
    download.binary_estimate = local_size > 0 ? local_size : null;
    if (download.archive_bytes != null && download.binary_estimate != null) {
        let estimate = _binary_plan(download.action, _NB_REL_BIN, archive_bytes, local_size,
            rollback, blocked, snapshot);
        for (let device in download.volumes)
            download.volumes[device].estimated_peak = estimate.volumes[device]?.peak;
    }
    let checksum = match(a.checksum || '', /^[a-fA-F0-9]{64}$/) ? lc(a.checksum) : '';
    let custom_download = _binary_plan('download', _NB_REL_BIN, null, null, rollback, blocked);
    custom_download.archive_bytes = null;
    custom_download.binary_estimate = null;

    let asu = null;
    if (a.check_upgrade) {
        let list = _popen_simple(_to('/sbin/sysupgrade -l 2>/dev/null', 8));
        let paths = _asu.service_paths(probe_running_via_ubus(), entry.target, _netbird_init_paths());
        asu = _asu.check(paths, list.code ? null : list.out, a.manifest);
    }
    return ok({
        upgrade: asu,
        plans: {
            release: _source_plan('release', null, entry,
                !a.checksum_source || a.checksum_source == 'release' ? checksum : '', cache).plan,
            opkg: _source_plan('opkg', null, entry, a.checksum_source == 'opkg' ? checksum : '', cache).plan,
            custom: a.version ? _source_plan('custom', _sanitize_version(a.version), entry, null, cache).plan : null,
            download,
            custom_download
        },
        binary_path: {
            state: entry.legacy ? 'legacy' : entry.state,
            iface_backend: probe_iface_backend(),
            service: entry.target ? _paths.service_name(entry.target) : null,
            owner: entry.owned_link ? 'netbird-release-init' : _package_owns(_NB_OPKG_BIN) ? 'netbird' : null,
            integrity: _trusted_binary(entry.target, null, cache) ? 'verified' :
                entry.target == _NB_OPKG_BIN && entry.managed ? 'owned_unverified' : 'unverified',
            target: entry.target, rom: _trusted_binary('/rom' + _NB_OPKG_BIN, null, cache),
            running: entry.process ? binary_fs.readlink(entry.process) : null,
            running_matches: _same_inode(entry.process, entry.target)
        },
        arch:              det.arch,
        uname_m:           det.uname_m,
        active_source:     active,
        configured_source: _uci_binary('binary_source', ''),
        running_version:   running,
        release: {
            installed: rel_installed,
            needs_verification: !!binary_fs.lstat(_NB_REL_BIN) && !rel_installed,
            version:   rel_version,
            path:      _NB_REL_BIN,
        },
        opkg: {
            version: opkg.netbird || '',
            path:    _NB_OPKG_BIN,
            binary_available: !!_feed_target(entry, cache),
            needs_verification: entry.managed && entry.node?.type == 'file' && !_trusted_binary(_NB_OPKG_BIN, null, cache),
            copy_preserved:   opkg_copy,
            lists_loaded:     _feed_lists_loaded(),
        },
        custom: {
            versions:       custom_out,
            active_version: active_custom_version,
        },
        latest_version:   latest,
        opkg_upgradable:  opkg_upgradable,
        pkg_mgr:          _pkg_mgr(),
        // 下载器不能带请求头时官方版下载会直接失败(见 _update_binary_locked),版本页据此提前提示装 curl。
        official_needs_curl: _official_needs_curl(),
        update_available: update_available,
        release_url:      '',
        luci_app_version: opkg.luci_app_netbird || '',
    });
}


// ─── 二进制操作互斥(advisory lock)──────────────────────────────────────────────
// rpcd 本身串行处理 ubus 调用,但「客户端 ubus 超时后重试 / 多会话并发」等边界仍可能让两个
// 二进制操作交错。原子 mkdir 锁让第二个操作快速失败,而非交错破坏(下载/换 symlink/重启 daemon)。
// 锁目录在 /tmp(tmpfs):进程被硬杀残留也会随重启自然清除;_binop_guard 用 try/catch 保证异常
// 路径也释放锁。ucode 不 hoist:这三个 helper 定义在所有二进制 _do_* 之前。
// 取锁失败时核实持有者,已不在则回收(见 _binop_lock_stale)。
function _binop_lock() {
    let q = shell_quote(_NB_BINOP_LOCK);
    let r = _popen_simple('mkdir ' + q + ' 2>/dev/null && echo $PPID > ' + q + '/owner && echo OK');
    if (trim(r.out) == 'OK')
        return true;
    if (!_binop_lock_stale())
        return false;
    _popen_simple('rm -rf ' + q + ' 2>/dev/null');
    r = _popen_simple('mkdir ' + q + ' 2>/dev/null && echo $PPID > ' + q + '/owner && echo OK');
    return trim(r.out) == 'OK';
}
function _binop_unlock() {
    _popen_simple('rm -rf ' + shell_quote(_NB_BINOP_LOCK) + ' 2>/dev/null');
}
// Remove only private download directories left by an interrupted worker.
function _sweep_binary_junk() {
    for (let dir in ['/tmp', _NB_REL_DIR]) {
        for (let name in lsdir(dir) || []) {
            let pattern = dir == '/tmp' ? /^nb-update\.[a-zA-Z0-9]{6}$/ : /^\.netbird-stage\.[a-zA-Z0-9]{6}$/;
            if (!match(name, pattern))
                continue;
            let path = dir + '/' + name;
            let node = binary_fs.lstat(path);
            if (node?.type == 'directory' && node.uid == 0 && (dir == '/tmp' || binary_fs.lstat(path + '/.managed')))
                _popen_simple('rm -rf ' + shell_quote(path));
        }
    }
}

function _binary_dir(path) {
    let dir = binary_fs.dirname(path);
    let r = _popen_simple('mkdir -p ' + shell_quote(dir) + ' && mktemp -d ' +
        shell_quote(dir + '/.netbird-stage.XXXXXX') + ' 2>/dev/null');
    let work = trim(r.out);
    if (r.code != 0 || binary_fs.dirname(work) != dir || !match(binary_fs.basename(work), /^\.netbird-stage\.[a-zA-Z0-9]{6}$/))
        return null;
    if (!_write_private(work + '/.managed', 'netbird\n')) {
        _popen_simple('rmdir ' + shell_quote(work) + ' 2>/dev/null');
        return null;
    }
    return work;
}

function _remove_stage(work) {
    if (work)
        _popen_simple('rm -rf ' + shell_quote(work) + ' 2>/dev/null');
}

function _management(bin) {
    let state = fetch_status_json(bin);
    if (state.ok && type(state.data?.management?.connected) == 'bool')
        return state.data.management.connected;
    let r = _popen_simple(_to(shell_quote(bin) + ' status 2>/dev/null', 3));
    if (r.code != 0)
        return null;
    let m = match(r.out, /(^|\n)Management:\s+(Connected|Disconnected)\b/);
    return m ? m[2] == 'Connected' : null;
}

function _service(verb, path) {
    let name = _paths.service_name(path || _paths.selected_path());
    if (verb == 'start' && path && name == 'netbird-managed')
        verb += ' transaction ' + shell_quote(path);
    let r = _popen_simple(_to('env NB_ENABLE_MANAGED=1 /etc/init.d/' + name + ' ' + verb + ' >/dev/null 2>&1', 8));
    return r.code == 0;
}

function _binary_stopped() {
    for (let i = 0; i < 8; i++) {
        if (_local_daemon() == null)
            return true;
        system('sleep 1');
    }
    return _local_daemon() == null;
}

function _binary_started(path, version, management, disconnect) {
    if (!_service('start', path))
        return false;
    for (let i = 0; i < 10; i++) {
        if (_same_inode(_local_daemon(), path)) {
            if (disconnect && _management(path) != null) {
                if (_popen_simple(_to(shell_quote(path) + ' down >/dev/null 2>&1', 5)).code != 0)
                    return false;
                disconnect = false;
            }
            let state = fetch_status_json(path);
            let daemon_version = state.ok ? state.data?.daemonVersion : null;
            let resolved = binary_fs.realpath(path);
            if (!daemon_version && resolved && _same_inode(_local_daemon(), resolved))
                daemon_version = _file_version(resolved);
            if (version && !disconnect && daemon_version == version && _management(path) === management)
                return true;
        }
        system('sleep 1');
    }
    return false;
}

function _save_source(source, version) {
    let c = uci.cursor();
    if (c.get('netbird_bin', 'binary') == null)
        c.set('netbird_bin', 'binary', 'netbird_bin');
    let changed = source == 'custom' && version != c.get('netbird_bin', 'binary', 'custom_version');
    if (changed && !c.set('netbird_bin', 'binary', 'custom_version', version))
        return false;
    if (!changed && c.get('netbird_bin', 'binary', 'binary_source') == source)
        return true;
    if (source != 'custom' && c.get('netbird_bin', 'binary', 'custom_version') != null)
        c.delete('netbird_bin', 'binary', 'custom_version');
    if (source == null)
        c.delete('netbird_bin', 'binary', 'binary_source');
    else if (!c.set('netbird_bin', 'binary', 'binary_source', source))
        return false;
    return _uci_commit(c, 'netbird_bin');
}

// rcS snapshots the startup queue before recovery recreates missing links.
// Keep the journal until procd reports the expected executable.
function _resume_on_boot(journal, path, enabled) {
    if (getenv('NB_RECOVER_BINARY_ON_BOOT') != '1' || !enabled ||
        !journal.restart || journal.disconnect)
        return true;
    let c = uci.cursor();
    let desired = c.get('netbird', 'runtime', 'desired_connected');
    if (desired == '0' || (desired != '1' && journal.management === false) ||
        c.get('netbird', 'settings', 'service_enabled') == '0')
        return true;
    if (!path || (!journal.legacy && _paths.selected_path() != path))
        return false;
    if (journal.legacy ? !(_legacy_provider() && _trusted_binary(_NB_REL_BIN)) : !_trusted_binary(path))
        return false;
    let name = _paths.service_name(path);
    if (name == 'netbird-managed' && _binary_autostart(_NB_OPKG_BIN) !== false)
        return false;
    for (let i = 0; i < 6; i++) {
        let probe = probe_running_via_ubus();
        let process = _local_daemon(probe);
        if (process != null)
            return probe.name == name && _same_inode(process, path);
        if (i == 0 && !_service('start', path))
            return false;
        system('sleep 1');
    }
    return false;
}

function _finish_binary(journal) {
    // Persist the completed state before allowing the package's independent
    // boot script to launch this path. An interrupted finish can be replayed.
    let marker = journal.work + '/finished';
    if (!binary_fs.lstat(marker) && !_write_private(marker, 'finished\n'))
        return false;
    if (journal.autostart && (system('sync') != 0 ||
        (!_binary_autostart() && (!_service('enable') || _binary_autostart() !== true))))
        return false;
    return _resume_on_boot(journal, journal.target, journal.autostart) && unlink(_NB_JOURNAL);
}

function _rollback_binary(journal) {
    let old = journal.work + '/previous';
    let has_moved = !binary_fs.lstat(journal.work + '/candidate');
    if (has_moved && journal.restart && _local_daemon() != null &&
        (!_service('stop') || !_binary_stopped()))
        return false;
    if (has_moved) {
        // Keep the rollback inode until path, provenance and daemon are restored.
        let restore = journal.work + '/restore';
        unlink(restore);
        if (journal.previous) {
            let node = binary_fs.lstat(old);
            if (node?.type == 'link') {
                if (!binary_fs.symlink(binary_fs.readlink(old), restore) || !binary_fs.rename(restore, journal.target))
                    return false;
            } else if (node?.type == 'file') {
                if (!binary_fs.rename(old, journal.target))
                    return false;
            } else if (!journal.old_hash || _binary_digest(journal.target) != journal.old_hash) {
                return false;
            }
        } else if (binary_fs.lstat(journal.target) && !unlink(journal.target)) {
            return false;
        }
        if (journal.proof) {
            let path = journal.target + '.sha256';
            if (!_write_private(restore, journal.proof + '\n') || !binary_fs.rename(restore, path))
                return false;
        } else if (journal.installs && binary_fs.lstat(journal.target + '.sha256') &&
            !unlink(journal.target + '.sha256')) {
            return false;
        }
    }
    if (journal.restart && getenv('NB_RECOVER_BINARY_ON_BOOT') != '1') {
        if (!_trusted_binary(journal.target))
            return false;
        if (_local_daemon() == null &&
            !_binary_started(journal.target, journal.version, journal.management, journal.disconnect))
            return false;
        if (!_same_inode(_local_daemon(), journal.target) || _management(journal.target) !== journal.management)
            return false;
    }
    return _finish_binary(journal);
}

function _set_enabled(path, enabled) {
    if (_binary_autostart(path) === enabled)
        return true;
    return _service(enabled ? 'enable' : 'disable', path) && _binary_autostart(path) === enabled;
}

function _restore_provider(j) {
    let process = _local_daemon();
    if (process != null && (!_same_inode(process, j.old) ||
        (j.legacy && probe_running_via_ubus().name == 'netbird-managed'))) {
        if (!_same_inode(process, j.next) || !_service('stop', j.next) || !_binary_stopped())
            return false;
    }
    if (!_save_source(j.source, j.custom))
        return false;
    if (j.restart && _local_daemon() == null && getenv('NB_RECOVER_BINARY_ON_BOOT') != '1' &&
        (!(j.legacy ? _legacy_provider() && _trusted_binary(_NB_REL_BIN) : _trusted_binary(j.old)) ||
         !_binary_started(j.old, j.version, j.management, j.disconnect)))
        return false;
    if (j.restart && getenv('NB_RECOVER_BINARY_ON_BOOT') != '1' &&
        (!_same_inode(_local_daemon(), j.old) || _management(j.old) !== j.management))
        return false;
    if (!_set_enabled(_NB_OPKG_BIN, j.stock) || !_set_enabled(_NB_REL_BIN, j.managed))
        return false;
    let enabled = _paths.service_name(j.old) == 'netbird' ? j.stock : j.managed;
    return _resume_on_boot(j, j.old, enabled) && unlink(_NB_JOURNAL);
}

function _switch_provider(entry, path, source, version, selected) {
    let restart = entry.process != null;
    let old = entry.target;
    if (access('/etc/netbird/config.json', 'f') && access('/root/.config/netbird/default.json', 'f'))
        return err(CODE.INSTALL_FAILED, 'Multiple NetBird profiles found. Verify the state directory first.');
    let stock = _binary_autostart(_NB_OPKG_BIN);
    let managed = _binary_autostart(_NB_REL_BIN);
    let desired = uci.cursor().get('netbird', 'runtime', 'desired_connected');
    let management = restart && _trusted_binary(entry.legacy ? _NB_REL_BIN : old) ? _management(old) : null;
    let previous = restart && management != null ? _file_version(old) : '';
    if (stock == null || managed == null || (restart && (!previous || (desired == '0' && management))))
        return err(CODE.INSTALL_FAILED, 'Cannot verify the previous service state.');
    let j = {
        provider: true, legacy: entry.legacy, old, next: path, stock, managed, restart, management,
        disconnect: desired == '0', version: previous,
        source: _uci_binary('binary_source', null), custom: _uci_binary('custom_version', null)
    };
    if (_popen_simple('mkdir -p ' + shell_quote(_NB_REL_DIR)).code != 0 ||
        !_write_private(_NB_JOURNAL + '.new', sprintf('%J', j)) ||
        !binary_fs.rename(_NB_JOURNAL + '.new', _NB_JOURNAL))
        return err(CODE.INSTALL_FAILED, 'Could not save provider rollback information.');
    try {
        if (system('sync') != 0 || !_set_enabled(_NB_OPKG_BIN, false) ||
            !_set_enabled(_NB_REL_BIN, false) || system('sync') != 0)
            die('Could not suspend autostart.');
        if (restart && (!_service('stop', old) || !_binary_stopped()))
            die('Could not stop the previous service.');
        if (_local_daemon() != null || (restart && !_binary_started(path, selected, management, j.disconnect)))
            die('Could not verify the selected service.');
        let enabled = old && _paths.service_name(old) == 'netbird' ? stock : managed;
        if (!_save_source(source, version) || !_set_enabled(path, !!enabled) || system('sync') != 0 ||
            !unlink(_NB_JOURNAL))
            die('Could not commit the provider change.');
    } catch (e) {
        let restored = _restore_provider(j);
        return err(CODE.INSTALL_FAILED, restored ? 'Provider switch failed. Previous settings restored.' :
            'Provider recovery pending. Check the router over LAN.');
    }
    return ok({ source, active_source: source, running_version: restart ? selected : '' });
}

function _recover_binary() {
    let file = binary_fs.lstat(_NB_JOURNAL);
    if (!file) {
        let pending = binary_fs.lstat(_NB_JOURNAL + '.new');
        if (pending && pending.type == 'file' && pending.uid == 0 &&
            !pending.perm.group_write && !pending.perm.other_write)
            unlink(_NB_JOURNAL + '.new');
        return true;
    }
    if (file.type != 'file' || file.uid != 0 || file.perm.group_write || file.perm.other_write)
        return false;
    try {
        let journal = json(binary_fs.readfile(_NB_JOURNAL, 4096) || '');
        if (journal.provider) {
            for (let path in [journal.old, journal.next])
                if (path != null && path != _NB_OPKG_BIN && path != '/usr/sbin/netbird' && !_managed_target(path))
                    return false;
            return _restore_provider(journal);
        }
        if (!_managed_target(journal.target) ||
            binary_fs.dirname(journal.work) != binary_fs.dirname(journal.target) ||
            !match(binary_fs.basename(journal.work), /^\.netbird-stage\.[a-zA-Z0-9]{6}$/) ||
            !binary_fs.lstat(journal.work + '/.managed'))
            return false;
        let finished = binary_fs.lstat(journal.work + '/finished') != null;
        if (!(finished ? _finish_binary(journal) : _rollback_binary(journal)))
            return false;
        _remove_stage(journal.work);
        return true;
    } catch (e) {
        return false;
    }
}

function _commit_binary(work, target, version, entry, digest) {
    if (!_managed_target(target) || target == _NB_OPKG_BAK || !entry.managed)
        return err(CODE.INSTALL_FAILED, 'Unsafe destination or ambiguous service.');
    let previous = binary_fs.lstat(target);
    if (previous && !_trusted_binary(target))
        return err(CODE.INSTALL_FAILED, 'Verify the existing client before replacing it.');
    let restart = entry.process != null &&
        (_same_inode(entry.process, target) || entry.target == target);
    let management = restart && _trusted_binary(entry.target) && _same_inode(entry.process, entry.target) ?
        _management(entry.target) : null;
    let desired = uci.cursor().get('netbird', 'runtime', 'desired_connected');
    if (restart && (management == null || (desired == '0' && management)))
        return err(CODE.INSTALL_FAILED, 'The running binary or connection state could not be verified. No changes were made.');
    let startup_path = entry.target == target || _same_inode(entry.target, target);
    let autostart = startup_path ? _binary_autostart() : false;
    if (autostart == null)
        return err(CODE.INSTALL_FAILED, 'Could not determine whether NetBird starts on boot.');
    let old_version = restart ? _file_version(entry.target) : '';
    if (restart && !old_version)
        return err(CODE.INSTALL_FAILED, 'Could not determine the previous NetBird version.');
    let backup = _snapshot_plan(target);
    if (backup.bytes > 0 &&
        _binary_space.calculate('rollback', [{ volume: _volume(binary_fs.dirname(target)), bytes: backup.bytes }],
            true, null).status != 'ready')
        return err(CODE.INSUFFICIENT_SPACE, 'Not enough space to preserve the previous binary for rollback.');
    let snapshot = work + '/previous';
    let old_hash = previous?.type == 'file' && backup.method != 'rom' ? _binary_digest(target) : '';
    if (previous?.type == 'file' && backup.method != 'rom' && !old_hash)
        return err(CODE.INSTALL_FAILED, 'Could not verify the rollback snapshot.');
    if (previous) {
        let link = backup.rom || (previous.type == 'link' ? binary_fs.readlink(target) : null);
        let prepared = link ? binary_fs.symlink(link, snapshot) :
            previous.type == 'file' && _popen_simple((backup.method == 'copy' ? 'cp -p ' : 'ln ') +
                shell_quote(target) + ' ' + shell_quote(snapshot)).code == 0 && _binary_digest(snapshot) == old_hash;
        if (!prepared)
            return err(CODE.INSTALL_FAILED, 'A rollback snapshot could not be prepared. No changes were made.');
    }
    let journal = {
        work, target, previous: !!previous, old_hash, restart, management, autostart, disconnect: desired == '0',
        version: old_version, proof: digest ? _proof(target) : '', installs: !!digest
    };
    // Record rollback before stopping the service. Commit the selected source after verification.
    if (_popen_simple('mkdir -p ' + shell_quote(_NB_REL_DIR)).code != 0 ||
        !_write_private(_NB_JOURNAL + '.new', sprintf('%J', journal)) ||
        !binary_fs.rename(_NB_JOURNAL + '.new', _NB_JOURNAL))
        return err(CODE.INSTALL_FAILED, 'Could not save binary rollback information.');
    try {
        if (autostart && (!_service('disable') || _binary_autostart() !== false || system('sync') != 0))
            die('Could not prevent NetBird from starting during recovery.');
        if (restart && (!_service('stop') || !_binary_stopped()))
            die('The NetBird service did not stop.');
        if (!binary_fs.rename(work + '/candidate', target))
            die('Could not switch the binary atomically.');
        if (digest && (!_write_private(work + '/proof', digest + '\n') ||
            !binary_fs.rename(work + '/proof', target + '.sha256')))
            die('Could not save binary verification information.');
        if (restart && !_binary_started(target, version, management, journal.disconnect))
            die('The new NetBird process did not restore its previous connection state.');
        if (!_finish_binary(journal))
            return err(CODE.INSTALL_FAILED, 'The binary was verified but autostart recovery is pending.');
        return ok({});
    } catch (e) {
        let restored = _rollback_binary(journal);
        return err(CODE.INSTALL_FAILED, (type(e) == 'string' ? e : 'Binary transaction failed.') +
            (restored ? ' The previous state was restored.' : ' Recovery is pending. Check the router over LAN.'));
    }
}

// _binop_guard(fn, req) — 取锁 → 清理历史残留 → 执行 fn → 释放锁(成功/异常路径都释放)。取不到锁返回忙错误。
function _binop_guard(fn, req) {
    if (!_binop_lock())
        return err(CODE.INSTALL_FAILED, 'Another binary operation is in progress; please wait and try again.');
    try {
        if (!_recover_binary()) {
            _binop_unlock();
            return err(CODE.INSTALL_FAILED, 'An interrupted binary operation could not be rolled back. Check the router over LAN.');
        }
        _sweep_binary_junk();
        let r = fn(req);
        if (!binary_fs.lstat(_NB_JOURNAL))
            _sweep_binary_junk();
        _binop_unlock();
        return r;
    } catch (e) {
        if (!binary_fs.lstat(_NB_JOURNAL))
            _sweep_binary_junk();
        _binop_unlock();
        return err(CODE.INTERNAL_ERROR, (e != null && e.message != null) ? e.message : `${e}`);
    }
}

// _update_binary_locked(req) — 下载官方/镜像 release 二进制,校验后装到 _NB_REL_BIN。
// 经 _do_update_binary 包一层 _binop_guard 互斥调用(见上)。
// args.url 非空=自定义镜像 URL(网络加速);空=GitHub releases/latest。
// Stage verified downloads next to the managed destination. Provider
// selection is a separate transaction and never writes the package path.
function _update_binary_locked(req) {
    let a = (req != null && req.args != null) ? req.args : (req || {});
    let custom_url = (type(a.url) == 'string') ? trim(a.url) : '';
    let is_custom = (length(custom_url) > 0);
    // tarball 下载超时(秒):手动下载默认 0=不限总时长,仅由「停止下载」取消;首连自动兜底
    // (_ensure_configured_binary)传短值(避免阻塞连接过久;超时则回落 feed)。
    let dl_secs = (a.dl_timeout != null && a.dl_timeout > 0) ? a.dl_timeout : 0;
    _progress_reset();
    _progress_phase('preparing', 'Preparing download...', '', 0);
    let fail_pre = function(code, message) {
        _progress_phase('failed', message, '', 0);
        return err(code, message);
    };

    let det = _detect_arch();
    let arch = det.arch;
    // release 自动选包需 arch 命中 netbird 官方发布的 4 架构(amd64/arm64/386/armv6);
    // 自定义 URL 不限架构(用户贴精确资产 → 支持 mips/mipsle/riscv 等),仅 step 6 以本机原生 ELF 校验。
    if (!is_custom && (length(arch) == 0 || !match(arch, _ARCH_RE)))
        return fail_pre(CODE.ARCH_MISMATCH, sprintf('No official auto-download for architecture %s (only amd64/arm64/386/armv6). Use the system package feed, or a custom URL pointing to a binary for your architecture.', det.uname_m || '?'));

    let entry = _binary_entry();
    if (!entry.managed || entry.legacy)
        return fail_pre(CODE.INSTALL_FAILED, 'The NetBird command path is not managed by the package or this app.');
    if (!is_custom && entry.target == _NB_REL_BIN && entry.process != null &&
        (!_trusted_binary(entry.target) || !_same_inode(entry.process, entry.target)))
        return fail_pre(CODE.INSTALL_FAILED, 'The running binary could not be verified for rollback.');

    // step 2 — 解析下载 URL + 文件名 + 版本(用于 checksums/日志)
    let dl_url = '';
    let dl_headers = [];
    let tarball = '';
    let ver = '';
    if (is_custom) {
        if (!match(custom_url, /^https?:\/\//))
            return fail_pre(CODE.INVALID_INPUT, 'The custom URL must start with http:// or https://.');
        dl_url = custom_url;
        let base_noq = custom_url;
        let qpos = index(base_noq, '?');
        if (qpos >= 0)
            base_noq = substr(base_noq, 0, qpos);
        let parts = split(base_noq, '/');
        tarball = parts[length(parts) - 1];
        let vm = match(tarball, /([0-9]+\.[0-9]+\.[0-9]+)/);
        if (vm)
            ver = vm[1];
    } else {
        // 官方来源必须用能带请求头的下载器(curl,或 24.10 起的 uclient-fetch):这样二进制和校验和
        // 都走 api.github.com 的资产地址。不能带头时只能走 github.com 的 releases/download 直链,
        // 而 github.com 的页面和 302 都带一行 4KB 以上的 Content-Security-Policy 头,22.03/23.05 自带的
        // uclient-fetch 读到这种超长头行就停住,一直等到 -T 超时才报 Connection timed out。
        // 所以在发起任何 GitHub 请求之前就失败,让首连自动下载也能立刻回落软件源。
        // 文案固定(按包管理器二选一),后台进度只回传 message,固定串前端才能按 po 翻译。
        if (_official_needs_curl())
            return fail_pre(CODE.DOWNLOAD_FAILED, _pkg_mgr() == 'apk'
                ? 'The download tool built into this router cannot read the responses from GitHub, so the official release cannot be downloaded. Install curl with "apk update && apk add curl", then try again.'
                : 'The download tool built into this router cannot read the responses from GitHub, so the official release cannot be downloaded. Install curl with "opkg update && opkg install curl", then try again.');
        ver = _latest_version();
        if (!match(ver, _SEMVER_RE))
            return fail_pre(CODE.INVALID_INPUT, 'Could not fetch or parse the latest version from GitHub (network failure or unexpected format).');
        tarball = 'netbird_' + ver + '_linux_' + arch + '.tar.gz';
        dl_url  = 'https://github.com/netbirdio/netbird/releases/download/v' + ver + '/' + tarball;
        let api_asset = _github_asset_api_url(ver, tarball);
        if (length(api_asset) > 0) {
            dl_url = api_asset;
            dl_headers = [ 'Accept: application/octet-stream' ];
        }
    }
    if (length(tarball) == 0)
        tarball = 'netbird_download.tar.gz';

    let progress_total = _http_content_length(dl_url, dl_headers);
    let temp_volume = _volume('/tmp');
    let cap = temp_volume && temp_volume.available != null ?
        temp_volume.available - 1024 * 1024 : 0;
    if (temp_volume?.memory)
        cap = min(cap, (temp_volume.ram || 0) - 4 * 1024 * 1024);
    // Keep room for the checksum list and filesystem rounding.
    cap = min(cap - 256 * 1024, 128 * 1024 * 1024);
    if (progress_total > 0)
        cap = min(cap, progress_total + 1024);
    let preview = _binary_plan(binary_fs.lstat(_NB_REL_BIN) ? 'replace' : 'download', _NB_REL_BIN,
        progress_total || null, null, !entry.process || _trusted_binary(entry.target), null);
    if (cap < 1024 * 1024 || (progress_total > 0 && cap < progress_total) || preview.status == 'blocked')
        return fail_pre(CODE.INSUFFICIENT_SPACE, 'Not enough temporary storage or RAM for the archive.');

    let mk = _popen_simple('mktemp -d /tmp/nb-update.XXXXXX 2>/dev/null');
    let work = trim(mk.out);
    if (mk.code != 0 || !match(work, /^\/tmp\/nb-update\.[a-zA-Z0-9]{6}$/))
        return fail_pre(CODE.INSTALL_FAILED, 'Could not prepare private download storage.');
    let tgz_path = work + '/download.pkg';
    let sums_path = work + '/checksums.txt';
    let staged = null;
    let cleanup = function() {
        _remove_stage(work);
        if (!binary_fs.lstat(_NB_JOURNAL))
            _remove_stage(staged);
    };
    let fail_work = function(code, message, phase) {
        _progress_phase(phase || 'failed', message, tgz_path, progress_total);
        cleanup();
        return err(code, message);
    };
    let cancel_work = function() {
        let message = 'Download stopped by user.';
        _progress_phase('canceled', message, tgz_path, progress_total);
        cleanup();
        return err(CODE.DOWNLOAD_CANCELED, message);
    };

    // step 3 — 下载 tarball(经 _dl_cmd 多下载器回落;下载器自带超时防卡死;URL 已 shell_quote)。
    _progress_phase('downloading', 'Downloading...', tgz_path, progress_total);
    let dl = _popen_simple('ulimit -f ' + int(cap / 512) + ' || exit 1; ' +
        _dl_cmd(dl_url, tgz_path, dl_secs || 180, progress_total, dl_headers));
    if (_progress_canceled() || dl.code == 130)
        return cancel_work();
    if (dl.code != 0) {
        return fail_work(CODE.DOWNLOAD_FAILED, 'The download failed or exceeded its temporary storage budget.');
    }
    _progress_phase('verifying', 'Verifying checksum and architecture...', tgz_path, progress_total);
    if (_progress_canceled())
        return cancel_work();
    // 下载器退出 0 仍可能拿到代理错误页/被截断的小文件(尤其自定义 URL/镜像)。NetBird 压缩包
    // 和直链 ELF 都远大于 1MB;小于该阈值直接按不完整下载处理并清理 work。
    let dl_kb = _file_size_kb(tgz_path);
    if (dl_kb < 1024)
        return fail_work(CODE.DOWNLOAD_FAILED,
                         sprintf('Downloaded file is incomplete or too small (%d KB); removed the partial download.', dl_kb < 0 ? 0 : dl_kb));

    // step 4 — 校验和。优先用用户在「自定义 URL」页填的校验和硬校验(按十六进制长度自动判算法:
    //   32=md5 / 40=sha1 / 64=sha256 / 128=sha512);否则有版本号就去 GitHub 抓官方 sha256
    //   checksums 比对。用户提供的校验和在解压/执行**之前**硬校验,不匹配立即中止(防 http:// 镜像
    //   被替换;md5/sha1 仅防意外损坏,抗篡改请用 sha256+)。
    //   官方 release 路径(非自定义 URL)必须核对成功才继续:checksums 取不到、或里面没有本资产名的条目,
    //   都在解压和以 root 执行 `version` 之前中止并清理 work——否则下载被替换或截断时会直接执行未校验的
    //   文件。自定义 URL 的镜像常不带 checksums 文件,仍按 best-effort 跳过并记 note。
    let checksum_note = '';
    let want_ck = (type(a.checksum) == 'string') ? lc(trim(a.checksum)) : '';
    if (length(want_ck) > 0) {
        let tool = '';
        if (match(want_ck, /^[0-9a-f]{32}$/))        tool = 'md5sum';
        else if (match(want_ck, /^[0-9a-f]{40}$/))   tool = 'sha1sum';
        else if (match(want_ck, /^[0-9a-f]{64}$/))   tool = 'sha256sum';
        else if (match(want_ck, /^[0-9a-f]{128}$/))  tool = 'sha512sum';
        if (length(tool) == 0)
            return fail_work(CODE.INVALID_INPUT, 'The checksum must be md5 (32), sha1 (40), sha256 (64) or sha512 (128) hexadecimal characters.');
        let lr = _popen_simple(tool + ' ' + shell_quote(tgz_path) + ' 2>/dev/null');
        let am = match(lr.out, /^([0-9a-fA-F]+)/);
        let actual = am ? lc(am[1]) : '';
        if (length(actual) == 0)
            return fail_work(CODE.INSTALL_FAILED, sprintf('Could not compute the checksum: %s is not available on this device.', tool));
        if (actual != want_ck)
            return fail_work(CODE.CHECKSUM_MISMATCH,
                             sprintf('Checksum mismatch (expected %s…, got %s…); aborted.',
                                     substr(want_ck, 0, 16), substr(actual, 0, 16)));
        checksum_note = sprintf('Checksum (%s) verified against the value you provided.', tool);
    } else if (match(ver, _SEMVER_RE)) {
        if (_progress_canceled())
            return cancel_work();
        let sums_name = 'netbird_' + ver + '_checksums.txt';
        let sums_url = 'https://github.com/netbirdio/netbird/releases/download/v' + ver + '/' + sums_name;
        let sums_headers = [];
        let sums_asset = _github_asset_api_url(ver, sums_name);
        if (length(sums_asset) > 0) {
            sums_url = sums_asset;
            sums_headers = [ 'Accept: application/octet-stream' ];
        }
        let ds = _popen_simple('ulimit -f 512 || exit 1; ' + _dl_cmd(sums_url, sums_path, 60, null, sums_headers));
        if (_progress_canceled())
            return cancel_work();
        if (ds.code == 0) {
            let sums_r = _popen_simple('cat ' + shell_quote(sums_path) + ' 2>/dev/null');
            let expected = '';
            for (let ln in split(sums_r.out, '\n')) {
                let mm = match(ln, /^([0-9a-fA-F]{64})\s+(\S+)$/);
                if (mm && mm[2] == tarball) {
                    expected = lc(mm[1]);
                    break;
                }
            }
            if (length(expected) == 64) {
                let local_r = _popen_simple('sha256sum ' + shell_quote(tgz_path) + ' 2>/dev/null');
                let am = match(local_r.out, /^([0-9a-fA-F]{64})/);
                let actual = am ? lc(am[1]) : '';
                if (actual != expected)
                    return fail_work(CODE.CHECKSUM_MISMATCH,
                                     sprintf('sha256 checksum mismatch (expected=%s… actual=%s); aborted',
                                             substr(expected, 0, 16), length(actual) == 64 ? substr(actual, 0, 16) : '(compute failed)'));
            } else {
                // 文案固定(不拼资产名),前端经后台进度只拿到 message,固定串才能按 po 翻译。
                return fail_work(CODE.CHECKSUM_MISMATCH,
                                 'The official checksum list has no entry for this download, so it was not installed. Try again later; the release may still be publishing its files.');
            }
        } else {
            return fail_work(CODE.CHECKSUM_MISMATCH,
                             'Could not download the official checksum list, so the download was not installed. Check that the router can reach github.com, then try again.');
        }
    } else {
        return fail_work(CODE.CHECKSUM_MISMATCH, 'Provide a trusted checksum for this download.');
    }

    _progress_phase('extracting', 'Extracting binary...', tgz_path, progress_total);
    if (_progress_canceled())
        return cancel_work();
    let direct = _elf_machine(tgz_path) > 0;
    let bytes = _file_size_bytes(tgz_path);
    if (!direct) {
        let listing = _popen_simple(_to('tar -tvzf ' + shell_quote(tgz_path) + ' netbird 2>/dev/null', 120));
        let member = match(trim(listing.out), /^-\S*\s+\S+\s+([0-9]+)\s+[^\n]*\snetbird$/);
        if (listing.code != 0 || !member)
            return fail_work(CODE.DOWNLOAD_FAILED, 'Could not determine the size of the archived binary.');
        bytes = int(member[1]);
    }
    let destination = _volume(_NB_REL_DIR);
    let reuse_archive = direct && temp_volume?.id && temp_volume.id == destination?.id;
    let plan = _binary_plan(binary_fs.lstat(_NB_REL_BIN) ? 'replace' : 'download', _NB_REL_BIN, 0,
        reuse_archive ? 0 : bytes, true, null, !is_custom ? _snapshot_plan(_NB_REL_BIN).bytes : 0);
    if (plan.status != 'ready' || bytes < 1024 * 1024)
        return fail_work(CODE.INSUFFICIENT_SPACE, 'Not enough space to stage the new binary while retaining the current file.');
    staged = _binary_dir(_NB_REL_BIN);
    if (!staged)
        return fail_work(CODE.INSTALL_FAILED, 'Could not create a private staging directory on the destination.');
    let new_bin = staged + '/candidate';
    let qarchive = shell_quote(tgz_path), qbin = shell_quote(new_bin);
    let extract = reuse_archive ?
        { code: binary_fs.rename(tgz_path, new_bin) ? 0 : 1 } :
        _popen_simple('ulimit -f ' + int((bytes + 511) / 512) + ' && ' +
            '{ ' + (direct ? 'cat ' : 'tar -xOzf ') + qarchive + (direct ? '' : ' netbird') + ' > ' + qbin + '; } 2>&1');
    if (extract.code != 0 && match(extract.out || '', /No space left|ENOSPC/i))
        return fail_work(CODE.INSUFFICIENT_SPACE, 'Storage filled up in staging. The previous binary was left in place.');
    if (extract.code != 0 || _file_size_bytes(new_bin) != bytes || !binary_fs.chmod(new_bin, 0755))
        return fail_work(CODE.INSTALL_FAILED, 'Could not extract the complete binary into staging.');
    unlink(tgz_path);
    if (!_valid_local_elf(new_bin))
        return fail_work(CODE.ARCH_MISMATCH, 'The staged executable does not match this device architecture.');
    let new_ver = _file_version(new_bin);
    if (!new_ver || (!is_custom && new_ver != ver))
        return fail_work(CODE.INSTALL_FAILED, 'Could not verify the version of the staged binary.');
    if (a.minimum && !_asu.compatible(new_ver, a.minimum))
        return fail_work(CODE.INSTALL_FAILED, 'The release is older than the saved profile.');
    let target_path = is_custom ? _custom_version_path(new_ver) : _NB_REL_BIN;
    let old = binary_fs.lstat(target_path);
    if (old && old.type != 'file')
        return fail_work(CODE.INSTALL_FAILED, 'The destination is not a regular file. It was left in place.');
    let from_ver = _trusted_binary(target_path) ? _file_version(target_path) : '';
    let digest = _binary_digest(new_bin);
    if (!digest)
        return fail_work(CODE.INSTALL_FAILED, 'Could not record the verified binary checksum.');
    _progress_phase('installing', 'Installing binary...', null, progress_total);
    if (_progress_canceled())
        return cancel_work();
    let result = _commit_binary(staged, target_path, new_ver, _binary_entry(), digest);
    if (!result.ok)
        return fail_work(result.code, result.message);
    _progress_phase('done', 'Binary installed.', null, progress_total);
    cleanup();
    return ok({ from: from_ver, to: new_ver, active_source: _active_source(), checksum_note, path: target_path, custom: is_custom });
}
// _do_update_binary(req) — _update_binary_locked 的互斥包装(二进制操作串行,见 _binop_guard)。
function _do_update_binary(req) { return _binop_guard(_update_binary_locked, req); }

function _set_binary_source_locked(req) {
    let a = req?.args || req || {};
    let source = a.source, version = _sanitize_version(a.version);
    if (source != 'release' && source != 'opkg' && source != 'custom')
        return err(CODE.INVALID_INPUT, 'source must be release, opkg, or custom.');
    let checksum = lc(a.checksum || '');
    if (checksum && !match(checksum, /^[a-f0-9]{64}$/))
        return err(CODE.INVALID_INPUT, 'Enter the trusted SHA-256 of the existing executable.');
    let entry = _binary_entry();
    let target = _source_plan(source, version, entry, checksum);
    let plan = target.plan;
    if (!!a.repair != plan.repair)
        return err(CODE.INSTALL_FAILED, 'Service state changed. Refresh and confirm the switch again.');
    entry = target.entry;
    if (source == 'opkg' && checksum && target.path != _NB_OPKG_BIN)
        return err(CODE.INVALID_INPUT, 'A package checksum applies to the installed package executable.');
    if (plan.status != 'ready')
        return err(plan.reason == 'insufficient_space' ? CODE.INSUFFICIENT_SPACE : CODE.INSTALL_FAILED,
            plan.reason == 'package_reinstall' ? 'Restore the package binary using the system package manager.' :
            'The binary source could not be safely switched: ' + plan.reason);
    let selected = _file_version(target.path);
    if (!selected)
        return err(CODE.INSTALL_FAILED, 'The selected binary could not report its version.');
    let marks = loadfile(_LIB + '/fwmark.uc')();
    let mark = marks.normalize(uci.cursor().get('netbird', 'settings', 'fwmark_base') || '');
    if (mark == null)
        return err(CODE.INVALID_INPUT, 'Invalid firewall mark base.');
    if (mark) {
        let parts = split(selected, '.');
        let init = '/etc/init.d/' + _paths.service_name(target.path);
        let request = _popen_simple(_to(init + ' fwmark_base 2>/dev/null', 3));
        if ((int(parts[0]) == 0 && int(parts[1]) < 78) || request.code || trim(request.out) != mark)
            return err(CODE.INSTALL_FAILED, 'The selected service cannot apply the configured firewall mark.');
    }
    if (checksum && _proof(target.path) != checksum) {
        let proof = _binary_dir(_proof_path(target.path));
        let saved = proof && _write_private(proof + '/verified', checksum + '\n') &&
            binary_fs.rename(proof + '/verified', _proof_path(target.path));
        _remove_stage(proof);
        if (!saved)
            return err(CODE.INSTALL_FAILED, 'Could not save binary verification information.');
    }
    if (target.current) {
        if (plan.repair) {
            let process = _local_daemon();
            if ((entry.process === null ? process !== null : !_same_inode(process, target.path)) ||
                !_set_enabled(_NB_OPKG_BIN, false))
                return err(CODE.INSTALL_FAILED, 'Could not disable package autostart.');
            return ok({ source, active_source: source, running_version: process ? selected : '' });
        }
        if (!_save_source(source, version))
            return err(CODE.INSTALL_FAILED, 'Could not save the selected binary source.');
        return ok({ source, already: true, active_source: _active_source(),
            running_version: entry.process ? _running_version(entry.target) : '' });
    }
    if (entry.process != null && probe_iface_backend().ready === false)
        return err(CODE.INSTALL_FAILED, 'Install WireGuard or TUN before switching clients.');
    return _switch_provider(entry, target.path, source, version, selected);
}
// _do_set_binary_source(req) — _set_binary_source_locked 的互斥包装(见 _binop_guard)。
function _do_set_binary_source(req) {
    return _binop_guard(function(request) {
        let r = _set_binary_source_locked(request);
        if (r.ok) {
            unlink('/var/run/netbird-asu-stock');
            unlink('/var/run/netbird-asu');
        }
        return r;
    }, req);
}

// _delete_custom_binary_locked(req) — 删除一个非 active 的自定义下载版本 netbird-v<ver>(多版本盘面清理)。
// 拒删正在使用的版本(防把 active 删掉致 daemon 跑空)。经 _do_delete_custom_binary 包 _binop_guard 互斥。
function _delete_custom_binary_locked(req) {
    let a = (req != null && req.args != null) ? req.args : (req || {});
    let version = _sanitize_version(a.version);
    if (length(version) == 0)
        return err(CODE.INVALID_INPUT, 'The version is missing or invalid.');
    let path = _custom_version_path(version);
    if (!access(path, 'f'))
        return err(CODE.NOT_INSTALLED, sprintf('Custom version v%s does not exist.', version));
    if (_same_inode(_active_binary_path(), path) || _same_inode(_local_daemon(), path))
        return err(CODE.INVALID_INPUT, sprintf('v%s is in use and cannot be deleted; switch to another source or version first.', version));
    let r = _popen_simple('rm -f ' + shell_quote(path) + ' 2>&1');
    if (r.code != 0 || access(path, 'f'))
        return err(CODE.INSTALL_FAILED, 'Failed to delete: ' + substr(r.out, 0, 200));
    unlink(path + '.sha256');
    return ok({ deleted: version });
}
// _do_delete_custom_binary(req) — _delete_custom_binary_locked 的互斥包装(见 _binop_guard)。
function _do_delete_custom_binary(req) { return _binop_guard(_delete_custom_binary_locked, req); }

// Only an explicitly configured release source can trigger a download on connect.
// 触发条件:① 配置来源=release ② release 尚非 active。动作:
//   - release 已下载 → 切过去;
//   - release 未下载 + 本机有官方 release 架构(amd64/arm64/386/armv6)→ 下载 GitHub latest 再切;
//   - 下载失败 / 本机无官方 release(mips 等)→ 静默保持现状(feed 兜底),配置仍记 release 待下次重试。
// **绝不抛错、绝不阻断连接**:任何分支失败都直接 return,调用方继续用当前 active 二进制连接。
// release 就位后即 no-op(后续连接零开销)。供 do_up 在连接前调用(因 ucode 不 hoist,定义在 do_up 之前)。
// 自动下载失败后的退避标记:GitHub 不可达时每次连接都重试会让连接白等多段下载超时
// (rpcd 单线程,期间整个 LuCI 停摆);失败后 30 分钟内不再自动下载,版本页手动下载不受影响。
const _NB_AUTODL_FAILED = '/tmp/luci-netbird-autodownload.failed';
const _NB_AUTODL_BACKOFF = 1800;

function _ensure_configured_binary() {
    if (binary_fs.lstat(_NB_JOURNAL) && !_binop_guard(function() { return ok({}); }, {}).ok)
        return;
    if (_uci_binary('binary_source', '') != 'release')
        return;
    if (_active_source() == 'release')
        return;                                       // 已是 release → no-op
    if (!_trusted_binary(_NB_REL_BIN)) {
        let det = _detect_arch();
        if (length(det.arch) == 0 || !match(det.arch, _ARCH_RE))
            return;                                   // 本机无官方 release(mips 等)→ feed 兜底
        // 有界下载(20s,用户拍板):正常网络 release ~20s 内下完;超时/慢链则回落 feed
        // (netbird-openwrt 源),release 留待下次连接重试。首连不久阻,避免连接转圈过长。
        let fst = stat(_NB_AUTODL_FAILED);
        if (fst != null && time() - fst.mtime < _NB_AUTODL_BACKOFF)
            return;                                   // 近期自动下载失败过 → 本次直接用 feed 兜底
        let up = _do_update_binary({ dl_timeout: 20 }); // 下载 GitHub latest release(envelope)
        if (type(up) != 'object' || up.ok != true) {
            let fd = open(_NB_AUTODL_FAILED, 'w');
            if (fd != null)
                fd.close();
            return;                                   // 下载失败/超时 → feed 兜底(daemon 未被牵连)
        }
        unlink(_NB_AUTODL_FAILED);
    }
    _do_set_binary_source({ source: 'release' });     // 切到 release(失败也不阻断;daemon 仍可连)
}

// ============================================================================
// install_iface_backend — 一键安装 WireGuard / TUN 内核后端
// ============================================================================
// 前端仅在 get_status.iface_backend.ready === false（高置信双缺）时显示按钮。
// 后端同样以 ready 为闸：已 ready 则幂等 no-op，避免健康机多此一举。
// 装什么由后端决定（绝不让前端硬编码包名）：
//   1) 优先 kmod-wireguard（NetBird 首选内核 WG 路径）
//   2) WG 装失败或装完复验仍缺 → 再试 kmod-tun（userspace wireguard-go 路径）
// 绝不触碰 netbird 包本身（remove / --force-reinstall / apk fix 红线）。
// 失败时原样截断回传包管理器输出，并按内核哈希失配 / 网络 / 源 分类 message+hint。

const _IFACE_INSTALL_LOCK = '/tmp/nb-iface-backend-install.lock';

// _classify_pkg_install_error(raw) → { message, hint }
// 把 opkg/apk 原始输出分成可行动类别；raw 始终由调用方另附，本函数只产摘要。
function _classify_pkg_install_error(raw) {
    let t = lc(raw || '');
    // 内核哈希锁定：kmod 依赖 kernel (= <ver>-<hash>)，厂商自编内核必然对不上。
    if (match(t, /satisfy_dependencies|cannot satisfy|unsatisfiable|broken packages|kernel\s*\(=\s*|depends on kernel|has no candidates for|conflicts with kernel/))
        return {
            message: 'Package install failed: kernel modules from the package feeds do not match this device kernel (common on vendor firmware with a custom kernel).',
            hint: 'Use kmod packages that match your running kernel (vendor firmware image), or flash stock OpenWrt/ImmortalWrt whose kernel matches the configured feeds.'
        };
    if (match(t, /failed to download|download failed|wget returned|network is unreachable|temporary failure resolving|connection refused|connection timed out|ssl[_\s]?error|could not resolve|no route to host|apk.*error.*fetch|unreachable/))
        return {
            message: 'Package install failed: could not reach the package feeds (network or DNS).',
            hint: 'Check WAN/DNS connectivity, then retry. You may need to run the package manager update manually first.'
        };
    if (match(t, /unknown package|no such package|has no candidates|not found in|package not found|error 404|404 not found/))
        return {
            message: 'Package install failed: the required package is not available in the configured feeds.',
            hint: 'Check /etc/opkg/distfeeds.conf or apk repositories, run a package list update, and ensure the release matches this image.'
        };
    if (match(t, /lock|locked|another instance|could not lock|failed to lock/))
        return {
            message: 'Package install failed: another package manager instance is already running.',
            hint: 'Wait for the other install/update to finish, then try again.'
        };
    return {
        message: 'Package install failed.',
        hint: 'See the package manager output below for the exact error.'
    };
}

// _pkg_install_exact(name) → { code, out, cmd }：精确包名安装（禁 glob）；复用 _pkg_mgr 分流。
// name 仅允许 [A-Za-z0-9._+-]，防注入；输出截到 2KiB。
function _pkg_install_exact(name) {
    if (!match(name || '', /^[A-Za-z0-9._+-]+$/))
        return { code: -1, out: 'refusing invalid package name', cmd: '' };
    let mgr = _pkg_mgr();
    let cmd;
    if (mgr == 'apk')
        cmd = 'apk add ' + name + ' 2>&1';   // 从已配置的签名软件源按名安装,保留签名校验
    else
        cmd = 'opkg install ' + name + ' 2>&1';
    let r = _popen_simple(cmd); // shell-audit-ok: name 经严格白名单校验
    return { code: r.code, out: substr(r.out || '', 0, 2048), cmd: cmd };
}

// _pkg_update_lists() → { code, out }：刷新索引；失败不阻断后续 install（可能本地缓存仍可用）。
function _pkg_update_lists() {
    let cmd = (_pkg_mgr() == 'apk') ? 'apk update 2>&1' : 'opkg update 2>&1';
    let r = _popen_simple(cmd); // shell-audit-ok: 纯字面常量
    return { code: r.code, out: substr(r.out || '', 0, 1024) };
}

// _iface_install_lock() → true 拿到锁 / false 已有并发安装。
function _iface_install_lock() {
    // mkdir 原子占位；成功=拿到锁。
    let r = _popen_simple('mkdir ' + shell_quote(_IFACE_INSTALL_LOCK) + ' 2>/dev/null');
    return r.code == 0;
}

function _iface_install_unlock() {
    _popen_simple('rmdir ' + shell_quote(_IFACE_INSTALL_LOCK) + ' 2>/dev/null');
}

// _do_install_iface_backend() — 写方法主体。
// 注意：不用 try/finally（22.03 ucode 无 finally）；所有 return 前显式 unlock。
function _do_install_iface_backend(req) {
    let before = probe_iface_backend();
    let mgr = _pkg_mgr();

    // 幂等：已有 WG 或 TUN 正证据 → 不跑包管理器。
    if (before.ready) {
        return ok({
            already: true,
            packages: [],
            pkg_mgr: mgr,
            iface_backend: before,
            output: ''
        });
    }

    if (!_iface_install_lock()) {
        return err(CODE.INSTALL_FAILED,
            'Another WireGuard/TUN package install is already in progress.',
            'Wait for it to finish, then retry if the warning is still shown.');
    }

    let installed = [];
    let outputs = [];
    let last_fail = null;

    // 刷新软件源索引（失败只记日志，仍尝试 install——缓存可能够用）。
    let upd = _pkg_update_lists();
    if (length(upd.out) > 0)
        push(outputs, 'update:\n' + upd.out);

    // 优先内核 WireGuard；NetBird 主路径。
    let wg = _pkg_install_exact('kmod-wireguard');
    push(outputs, wg.cmd + '\n' + wg.out);
    if (wg.code == 0)
        push(installed, 'kmod-wireguard');
    else
        last_fail = wg;

    let mid = probe_iface_backend();
    // WG 已就绪则不必再动 TUN；否则退而装 kmod-tun（userspace 路径）。
    if (!mid.ready) {
        let tun = _pkg_install_exact('kmod-tun');
        push(outputs, tun.cmd + '\n' + tun.out);
        if (tun.code == 0)
            push(installed, 'kmod-tun');
        else if (last_fail == null || wg.code == 0)
            last_fail = tun;
    }

    let after = probe_iface_backend();
    let raw = substr(join('\n---\n', outputs), 0, 2400);

    if (after.ready) {
        _iface_install_unlock();
        return ok({
            already: false,
            packages: installed,
            pkg_mgr: mgr,
            iface_backend: after,
            output: raw
        });
    }

    // 包管理器都失败，或装上了但复验仍双缺（错版本 kmod / 需重启等）。
    if (length(installed) == 0 && last_fail != null) {
        let cls = _classify_pkg_install_error(last_fail.out);
        _iface_install_unlock();
        return err(CODE.INSTALL_FAILED,
            cls.message + ' Output: ' + substr(trim(last_fail.out), 0, 900),
            cls.hint);
    }

    let pkgs_txt = (length(installed) > 0) ? join(', ', installed) : '(none)';
    _iface_install_unlock();
    return err(CODE.INSTALL_FAILED,
        'Packages were processed but WireGuard/TUN is still unavailable after re-probe. Installed: ' +
        pkgs_txt + '. Output: ' + substr(trim(raw), 0, 900),
        'If packages installed successfully, reboot the device and check again. Vendor kernels may still lack a matching module.');
}

// _do_up(req) — do_up 方法主体（流程见方法表 do_up 注释）；do_reconnect 复用。
function _do_up(req) {
    let a = (req != null && req.args != null) ? req.args : (req || {});
    let arg_url = (type(a.management_url) == 'string') ? a.management_url : '';
    let setup_key = (type(a.setup_key) == 'string') ? a.setup_key : '';  // 瞬时

    let mr = _resolve_mgmt_url(arg_url);
    if (!mr.ok)
        return err(CODE.INVALID_INPUT, mr.message);

    _ensure_helper_services();

    // 仅当 caller 显式传入合法 url 才持久化（非机密）
    if (length(arg_url) > 0)
        _persist_mgmt_url(arg_url);

    // 首连兜底:显式配置来源=release 但 release 未就位时,先下载并切到 release
    // (失败则用 feed 兜底,绝不阻断本次连接)。release 就位后 no-op。注:首次会增加
    // ~数十秒下载耗时(前端 do_up 已是长调用,见上轮询说明)。watchdog 的周期重连只恢复
    // 已有连接、不做下载:rpcd 单线程,重连里的下载会让整个 LuCI 周期性停摆。
    if (!access('/var/run/netbird-asu', 'f') && !(type(a.caller) == 'string' && a.caller == 'watchdog'))
        _ensure_configured_binary();
    if (binary_fs.lstat(_NB_JOURNAL))
        return err(CODE.CONNECT_FAILED, 'Resolve the interrupted NetBird switch before starting the service.');

    let bin = resolve_netbird_bin();
    if (bin == null)
        return err(CODE.NOT_INSTALLED, 'The netbird binary is not installed.');

    // 分叉自愈：daemon 持有的 management URL 与本次期望不一致时，up 前先 down。
    // daemon 启动时可能从磁盘读入过期/默认 ManagementURL（如旧版本包写下的遗留
    // 默认值，或配置目录落在 tmpfs、重启后被持久的旧文件重新播种），随后
    // auto-connect 引擎对旧地址持续重试；引擎忙时 Login 请求推不进，
    // `up --management-url` 在有界墙钟内写不进新 URL。down 停掉引擎后，同样的
    // up 数秒内即可把新 URL 写进 daemon 配置（写入先于登录完成，不依赖登录
    // 成功）。仅在确认分叉时 down：URL 一致的瞬时断连不能无差别 down——
    // 管理面断连期间 P2P 数据面可能仍在工作。
    if (mr.url != null) {
        let held = _daemon_mgmt_url(bin);
        if (held != null && _norm_mgmt_url(held) != _norm_mgmt_url(mr.url))
            _exec_short_verb(bin, 'down');
    }

    let reconnect_with_existing_identity = (length(setup_key) == 0);
    // 注销后/全新设备(daemon NeedsLogin = 无本地身份)上的空 key 连接
    // 注定失败——daemon 只会反复 "no peer auth method provided",25s 墙钟耗尽
    // 后才能归因,期间 desired 还被置 1 引来 watchdog 叠加重试。识别到该态
    // 立即返回明确错误(不置 desired、不跑墙钟)。判定复用 classify_status_text:
    // 只锚定 NeedsLogin——LoginFailed/Idle 等**有身份**形态的空 key 重连是
    // 合法恢复路径,不拦;老版本 daemon 注销后文本形态不同(不报 NeedsLogin)
    // 则识别不出,按原路径走,无回归。
    if (reconnect_with_existing_identity) {
        let stx = _exec_short_verb(bin, 'status');
        if (classify_status_text(stx.stdout) == 'needs_login') {
            _persist_runtime_error('A setup key is required to log in: this device has no stored NetBird identity.');
            return err(CODE.CONNECT_FAILED,
                'A setup key is required to log in: this device has no stored NetBird identity.',
                'Enter a setup key from the NetBird console and click Connect. Keys are never stored on this device; "Last used" is only a masked hint.');
        }
    }
    // watchdog 发起的重连只是"执行已有意图",不应改写 desired_connected;只有用户发起的
    // 连接才预置 desired=1(表达意图,即便本次超时也让 watchdog 续连)。否则 watchdog 会反复
    // 把刚被认证 fatal/key 超时刻意清成 0 的 desired 重新写回 1,使刻意的停止无法生效。
    let from_watchdog = (type(a.caller) == 'string' && a.caller == 'watchdog');
    if (reconnect_with_existing_identity && !from_watchdog)
        _set_desired_connected(true);

    // 首次登录（带 setup key）：若本插件从未成功应用过设置（/var/run 指纹缺失，典型为全新
    // 安装或注销后），daemon 配置可能仍是 netbird 默认值。先落「待应用」标记，登录成功后由
    // _apply_pending_settings 补一次应用，确保 UCI 的 up 参数（如 enable_dns=0 →
    // --disable-dns=true）在第一次连接时就生效，而不是等用户回设置页保存一次。
    // 指纹存在时不落标记：普通重连/重复登录不做多余的 down→up。
    if (length(setup_key) > 0 && !access(_NB_SETTINGS_APPLIED, 'f'))
        _mark_settings_pending();

    let log_before = _recent_log_text(100);
    // watchdog 的周期重连用短墙钟 + 短确认轮询:管理端不可达时 netbird up 内部
    // backoff 不返回,每次尝试都会跑满墙钟;同脚本 RPC 串行使状态页在此期间排队,
    // 长尝试 = 页面长时间假死。健康恢复场景 up 几秒即返回,10s 足够;真不可达时
    // 缩短的只是「注定失败的等待」,下一轮尝试与 30s 状态巡检兜底恢复。
    // 用户点击的连接保持 25s/6 轮:错误归因需要让 CLI/daemon 日志有时间沉淀。
    let r = _run_auth_cmd(bin, 'up', mr.url, setup_key, 4096, from_watchdog ? 10 : 25);
    // 安全加固：若 CLI 把 setup_key 回显进 stdout，先脱敏再用于任何错误回传。
    if (length(setup_key) > 0 && r.stdout != null)
        r.stdout = replace(r.stdout, setup_key, '***');

    // 认证 fatal 早退：CLI 被墙钟杀掉（stdout 带 wrapper 的 timed out 标记）
    // 且日志已沉淀可归因的认证错误（如 setup key 被拒）时，_poll_connected
    // 纯属白等——daemon 对无效/过期 key 无限 backoff，绝不会自行连上；而
    // uhttpd 对浏览器 /ubus 调用有 60s 硬上限（script_timeout 默认值），多等的轮询会
    // 把总墙钟推过掐断线，前端只能收到裸 -32003 而非下面的归因文案。
    // 门槛必须含"CLI 是被杀的"：有效 key 的成功登录 CLI 会在墙钟内自行
    // 返回（不带标记），不会进此分支——成功路径中 daemon 早期也可能落
    // PermissionDenied/no peer auth method 之类瞬时行，仅凭日志归因会误杀。
    let cli_timed_out = !!match(r.stdout || '', /netbird command timed out after/);
    if (cli_timed_out) {
        let early_auth = _auth_failure_from_attempt(r.stdout || '', log_before, _recent_log_text(100));
        if (early_auth != null) {
            setup_key = '';
            _exec_short_verb(bin, 'down');
            _set_desired_connected(false);
            _persist_runtime_error(early_auth.message);
            return err(CODE.CONNECT_FAILED, early_auth.message, early_auth.hint);
        }
    }

    // CLI 立即失败且轮询无法改变结果（用法错误/服务未运行）：直接返回原因，不再空等。
    let immediate = _cli_immediate_error(r);
    if (immediate != null) {
        setup_key = '';
        _persist_runtime_error(immediate.message);
        return err(CODE.CONNECT_FAILED, immediate.message, immediate.hint);
    }

    // exec 后同步轮询确认（不信任 up 退出码本身）
    let poll = _poll_connected(bin, from_watchdog ? 3 : 6);
    if (poll.connected) {
        // 认证成功：把本次 setup_key 算成打码 hint 存 UCI（只存打码串，原始 key 用完即弃）。
        if (length(setup_key) > 0)
            _persist_setup_key_hint(setup_key);
        setup_key = '';  // 立即清零瞬时密钥（密钥绝不入 UCI）
        // 重连后定向 flush 经 netbird 设备路由的在途 conntrack:断开期间被钉在错误路由
        // (br-lan)的持续转发流(LAN 主机 ping -t 对端子网)不会自愈,flush 后即恢复
        // (断开期间被钉错路由的流不自愈,flush 后恢复)。只 flush wtX-routed 目的,绝不全表(安全红线)。
        _flush_reconnect_conntrack();
        let mgmt = (poll.json != null && poll.json.management != null) ? poll.json.management : {};
        _set_desired_connected(true);
        _clear_runtime_error();
        _apply_pending_settings();
        return ok({
            connected: true,
            management_url: mgmt.url || mr.url || '',
            netbirdIp: (poll.json != null) ? (poll.json.netbirdIp || '') : '',
        });
    }
    setup_key = '';  // 超时分支同样清零瞬时密钥（密钥绝不入 UCI）
    let log_after = _recent_log_text(100);
    let auth = _auth_failure_from_attempt(r.stdout || '', log_before, log_after);
    if (auth != null) {
        _exec_short_verb(bin, 'down');
        _set_desired_connected(false);
        _persist_runtime_error(auth.message);
        return err(CODE.CONNECT_FAILED, auth.message, auth.hint);
    }
    // 先分类 transient(管理端不可达/DNS/连接拒绝/超时),拿到比泛化超时更可定位的原因;
    // 两条路径都复用它,带 key 路径不再丢失具体原因。
    // 只认本次尝试的输出和新增日志,旧日志里的网络错误不算这次失败的原因;判断不了就给中性结果。
    let transient = _classify_transient_connect_failure(_strip_local_ipc_lines(
        (r.stdout || '') + '\n' + _lines_added_since(log_before, log_after)));
    if (!reconnect_with_existing_identity) {
        // 带 setup key 的首连超时(非 fatal):netbird daemon 仍会在后台用该 key 续试注册,
        // 前端已判失败 → 显式 down 停住后台续试,并清 desired_connected:该位可能早被之前的
        // 成功连接/watchdog adopt 置 1,若不清,watchdog 下一轮会用空 key 把连接拉回、抵消
        // 这里的 down。停止后需用户重新点击连接。
        _exec_short_verb(bin, 'down');
        _set_desired_connected(false);
        let msg = (transient != null) ? transient.message
            : 'NetBird did not become connected before the timeout.';
        _persist_runtime_error(msg);
        return err(CODE.CONNECT_FAILED, msg,
            'Check the Logs tab for the last NetBird message, then try again.');
    }
    // 空 key 重连超时:desired_connected=1,交 watchdog 继续重连(transient 提示会持续重连)。
    if (transient != null) {
        _persist_runtime_error(transient.message);
        return err(CODE.CONNECT_FAILED, transient.message, transient.hint);
    }
    // watchdog 的尝试窗口只有 10s,没有新证据时不覆盖上次的具体原因(如管理服务器不可达)。
    if (!from_watchdog)
        _persist_runtime_error('NetBird did not become connected before the timeout.');
    return err(CODE.CONNECT_FAILED,
        'NetBird did not become connected before the timeout.',
        'Check the Logs tab for the last NetBird message, then try again.');
}

// _do_reconnect() — 在一次 RPC 内完成 down → up（空 key，沿用已有身份）。
// 不能由前端串联 do_down + do_up：经 NetBird 隧道访问 LuCI 时，down 会切断承载后续请求的
// 通道，第二个 RPC 到不了路由器；且 do_down 会把 desired_connected 清 0，watchdog 也不会恢复，
// 设备停在断开态。在后端一次做完则不依赖浏览器连接：客户端断开或 uhttpd 超时掐断后，
// rpcd 仍会把方法执行完。down 之前先置 desired_connected=1，本调用中途异常时由 watchdog 连回。
function _do_reconnect(req) {
    let bin = resolve_netbird_bin();
    if (bin == null)
        return err(CODE.NOT_INSTALLED, 'The netbird binary is not installed.');
    _set_desired_connected(true);
    let r = _exec_short_verb(bin, 'down');
    // 与 do_down 一致：down 因「本就断开」非零退出视为成功；仅 popen 失败(-1)透传。
    if (r.code == -1)
        return err(CODE.CLI_ERROR, r.stdout || 'netbird down failed');
    return _do_up({ args: { management_url: '', setup_key: '', caller: '' } });
}

// No downloads in rpcd or uci-defaults. Reuse the binary transaction lock.
const _ASU_STATUS = '/var/run/netbird-asu';
const _ASU_FALLBACK = '/var/run/netbird-asu-stock';

function _asu_status(reason) {
    unlink(_ASU_STATUS);
    _write_private(_ASU_STATUS, reason);
    return ok({});
}

function _asu_enabled() {
    let c = uci.cursor();
    return c.get('netbird', 'runtime', 'desired_connected') == '1' &&
        c.get('netbird', 'settings', 'service_enabled') == '1';
}

function _asu_mark_compatible(path, version) {
    let raw = uci.cursor().get('netbird', 'settings', 'fwmark_base') || '';
    if (!raw) return true;
    let mark = loadfile(_LIB + '/fwmark.uc')().normalize(raw);
    if (!mark || !_asu.compatible(version, '0.78.0')) return false;
    let r = _popen_simple(_to('/etc/init.d/' + _paths.service_name(path) + ' fwmark_base 2>/dev/null', 3));
    return !r.code && trim(r.out) == mark;
}

function _asu_compatible(path, info, previous) {
    let stock = path == _NB_OPKG_BIN;
    if (!_trusted_binary(path) || !_compatible_binary_service(stock ? 'opkg' : 'release'))
        return false;
    let version = _file_version(path);
    if (!_asu.compatible(version, previous)) return false;
    if (stock) {
        let init = binary_fs.readfile('/etc/init.d/netbird', 8192) || '';
        if (index(init, info.layout == 'config' ? 'NB_CONFIG="/etc/netbird/config.json"' :
            'NB_STATE_DIR="/root/.config/netbird"') < 0) return false;
    }
    return _asu_mark_compatible(path, version);
}

function _asu_disabled() {
    let c = uci.cursor();
    return c.get('netbird', 'runtime', 'desired_connected') == '0' ||
        c.get('netbird', 'settings', 'service_enabled') == '0';
}

function _asu_needed() {
    if (binary_fs.lstat(_NB_JOURNAL)) return false;
    if (_asu_disabled()) return true;
    if (!_asu_enabled() || !_uci_binary('profile_version', '')) return false;
    // On normal boots leave an intact installation to its own rcS slot.
    // uci-defaults runs before the first boot after upgrade and may have
    // created links after procd took its snapshot of the startup queue.
    if (getenv('NB_ASU_PREPARE') != 'boot' || binary_fs.lstat(_ASU_STATUS))
        return true;
    let wanted = _paths.selected_path(true);
    let managed = _paths.service_name(wanted) == 'netbird-managed';
    return !wanted || !access(wanted, 'x') || _binary_autostart(wanted) !== true ||
        _binary_autostart(managed ? _NB_OPKG_BIN : _NB_REL_BIN) !== false ||
        !!_asu.inventory().reason;
}

function _asu_prepare(options) {
    let previous = _uci_binary('profile_version', '');
    let source = _uci_binary('binary_source', '');
    if (binary_fs.lstat(_NB_JOURNAL)) return ok({});
    let stock = binary_fs.lstat(_NB_OPKG_BIN)?.type == 'file' && _package_owns(_NB_OPKG_BIN) &&
        _package_owns('/etc/init.d/netbird');
    // A legacy backup cannot establish profile compatibility. Only fence
    // an unsafe stock boot slot, without selecting or starting a provider.
    if (options.mark_only) {
        if (!stock || _binary_autostart(_NB_OPKG_BIN) !== true) return ok({});
        if (_trusted_binary(_NB_OPKG_BIN) && _asu_mark_compatible(_NB_OPKG_BIN, _file_version(_NB_OPKG_BIN)))
            return ok({});
        if (!_set_enabled(_NB_OPKG_BIN, false)) return _asu_status('service');
        if (_binary_autostart(_NB_REL_BIN) === true) return ok({});
        return _asu_status('unavailable');
    }
    // Older backups have connection intent but no version or layout.
    if (_asu_disabled()) {
        let disabled = !stock || _set_enabled(_NB_OPKG_BIN, false);
        // The managed launcher honours manual disconnect itself. Preserve its
        // normal boot slot unless the user disabled the service altogether.
        if (uci.cursor().get('netbird', 'settings', 'service_enabled') == '0')
            disabled = _set_enabled(_NB_REL_BIN, false) && disabled;
        return _asu_status(disabled ? 'disabled' : 'service');
    }
    if (!previous || _local_daemon() !== null || !_asu_enabled() ||
        (source && source != 'release' && source != 'opkg' && source != 'custom'))
        return ok({});
    let info = _asu.inventory();
    let managed = source == 'release' || source == 'custom';
    let wanted = _paths.selected_path(true);
    let valid = !info.reason && info.layout == _uci_binary('profile_layout', '');
    let bundled = valid && managed && wanted && _asu_compatible(wanted, info, previous) &&
        (source != 'custom' || _file_version(wanted) == _uci_binary('custom_version', ''));
    let fallback = valid && stock && !bundled && _asu_compatible(_NB_OPKG_BIN, info, previous);
    if (stock && !_set_enabled(_NB_OPKG_BIN, !!fallback))
        return _asu_status('service');
    if (!_set_enabled(_NB_REL_BIN, !!bundled))
        return _asu_status('service');
    unlink(_ASU_FALLBACK);
    if (fallback && managed && !_write_private(_ASU_FALLBACK, source))
        return _asu_status('service');
    if (!valid) return _asu_status('profile');
    // rcS may have captured the boot queue before enable created the link.
    // Ask procd for the same instance once, never start a second provider.
    if ((bundled || fallback) && getenv('NB_ASU_PREPARE') == 'boot' &&
        (_local_daemon() !== null || !_service('start')))
        return _asu_status('service');
    if (bundled || (fallback && !managed)) return _asu_status('ready');
    if (source == 'release' && !binary_fs.lstat(_NB_REL_BIN))
        return _asu_status('waiting');
    return _asu_status(fallback ? 'fallback' : 'unavailable');
}

function _asu_download() {
    let previous = _uci_binary('profile_version', '');
    let info = _asu.inventory();
    if (!_asu_enabled() || _uci_binary('binary_source', '') != 'release' ||
        !previous || info.reason || info.layout != _uci_binary('profile_layout', ''))
        return _asu_status('profile');
    if (!binary_fs.lstat(_NB_REL_BIN)) {
        let r = _update_binary_locked({ dl_timeout: 45, minimum: previous });
        if (!r.ok) return _asu_status(r.code == CODE.INSUFFICIENT_SPACE ? 'space' : 'download');
    }
    if (!_asu_enabled() || _uci_binary('binary_source', '') != 'release' ||
        !_asu_compatible(_NB_REL_BIN, info, previous))
        return _asu_status('unavailable');
    let switched = _set_binary_source_locked({ source: 'release' });
    if (!switched.ok) return _asu_status('service');
    unlink(_ASU_FALLBACK);
    if (_local_daemon() === null && _asu_enabled() &&
        (!_set_enabled(_NB_REL_BIN, true) || !_service('start')))
        return _asu_status('service');
    return _asu_status('ready');
}

if (getenv('NB_ASU_RECORD') == '1') {
    let probe = probe_running_via_ubus();
    let path = _paths.selected_path();
    let info = _asu.inventory();
    if (probe.conflict || !_same_inode(_local_daemon(probe), path) || info.reason ||
        !_asu.matches(info, _asu.service_paths(probe, path, {})) ||
        !_paths.resolve_netbird_bin())
        return { ok: false };
    let version = _file_version(path);
    if (!version) return { ok: false };
    let c = uci.cursor();
    if (version == c.get('netbird_bin', 'binary', 'profile_version') &&
        info.layout == c.get('netbird_bin', 'binary', 'profile_layout'))
        return ok({});
    return { ok: c.set('netbird_bin', 'binary', 'profile_version', version) &&
        c.set('netbird_bin', 'binary', 'profile_layout', info.layout) && _uci_commit(c, 'netbird_bin') };
}

if (getenv('NB_ASU_PREPARE') == '1' || getenv('NB_ASU_PREPARE') == 'boot') {
    if (_asu_needed()) return _binop_guard(_asu_prepare, {});
    if (!binary_fs.lstat(_NB_JOURNAL) && uci.cursor().get('netbird', 'settings', 'fwmark_base') &&
        _binary_autostart(_NB_OPKG_BIN) === true)
        return _binop_guard(_asu_prepare, { mark_only: true });
    return ok({});
}
if (getenv('NB_ASU_DOWNLOAD') == '1')
    return _binop_guard(_asu_download, {});

// The existing settings service invokes this once at boot, before NetBird starts.
if (getenv('NB_RECOVER_BINARY_ON_BOOT') == '1')
    return _binop_guard(function () { return ok({}); }, {});


let services = {
    'luci.netbird': {
        // ==== 13 read ====（ACL read.ubus.luci.netbird 对齐）

        // 任何态都 ok:true；data.status 暴露 5 态字面量
        get_status: {
            args: {},
            call: _safe(function() {
                let status = probe_state();
                status.conntrack = access('/usr/sbin/conntrack', 'x') || access('/usr/bin/conntrack', 'x');
                return ok(status);
            }),
        },

        // 友好化：非 running 态 ok:true + 空 lines + state + note
        // 数据源（改动 1，对齐 OPNsense，显示真实 peer 活动）：
        //   优先读 netbird 守护进程日志文件 /var/log/netbird/client.log（默认路径，含
        //   真实 peer 握手/relay/连接日志，不进 syslog）。文件大（~12MB），故只 tail -n <limit>
        //   读尾部，绝不全读。文件不存在则回退 logread -e netbird（兼容日志走 syslog 的部署）。
        //   返回 source: 'daemon'|'syslog' 标识，供前端选解析器。
        //   running + 文件存在但空 → ok:true + note:'no_logs_in_ring'
        get_logs: {
            args: { limit: 200, since_ts: 0 },
            call: _safe(function(req) {
                // 不以 running 为前提:需要登录、服务停止或崩溃时恰恰最需要看日志。
                let st = probe_state();

                // 参数取值兼容：rpcd 把 args 传入 req.args；防御性处理 null / 非数字
                let a = (req != null && req.args != null) ? req.args : (req || {});
                let limit = +a.limit;
                if (limit == null || limit != limit || limit == 0) limit = 200;  // NaN/0 默认
                if (limit < 1)    limit = 1;
                if (limit > 1000) limit = 1000;

                // 数据源选择 + 读取（路径/命令均字面常量，无用户输入；limit 已 clamp 为整数）。
                let src = _read_daemon_logs(limit);

                let lines = src.lines;
                let total = length(lines);
                // tail -n 已在 shell 侧截到尾部 limit 行；source=syslog 时 logread 可能超 limit。
                let truncated = src.truncated || (total > limit);
                if (total > limit)
                    lines = slice(lines, total - limit);

                let data = { lines: lines, truncated: truncated, source: src.source, state: st.status };
                if (length(lines) == 0)
                    data.note = (st.status == 'running') ? 'no_logs_in_ring' : 'service not running, logs unavailable';
                return ok(data);
            }),
        },

        // 非 running 返 err+code；running 返 peers details 数组 + 计数。
        // 0.72.4 `status --json` 的 peers 是对象 {total,connected,details:[...]}，
        // 旧代码把整个对象当数组返回（bug）；此处解包 details 并透传计数。
        // peer 对象字段来自 0.72.4 status --json 的 peers.details。
        list_peers: {
            args: {},
            call: _safe(function() {
                let g = _require_running();
                if (g._gate) return g._gate;
                let js = g._json;
                let connected = !!(js != null && js.management != null && js.management.connected);
                let p = (js != null && js.peers != null) ? js.peers : {};
                let details = (p.details != null) ? p.details : [];
                return ok({
                    peers: details,
                    total: (p.total != null) ? p.total : length(details),
                    connected_count: (p.connected != null) ? p.connected : 0,
                    connected: connected,
                });
            }),
        },

        // 非 running 返 err+code；running 透传 networks 字段（缺失 []）
        list_networks: {
            args: {},
            call: _safe(function() {
                let g = _require_running();
                if (g._gate) return g._gate;
                let js = g._json;
                let connected = !!(js != null && js.management != null && js.management.connected);
                return ok({ networks: js.networks || [], connected: connected });
            }),
        },

        // list_exit_nodes — 可用 exit node（0.0.0.0/0 路由）清单 + 各自选中态。
        // 非 running 返 err+code；running 但未连接管理端 → ok + connected:false + 空表
        // （networks list 依赖 engine，未连接时必报错，这里直接短路成友好态）。
        // ACL: 方法名已加入 read.ubus.luci.netbird（一字不差）。
        list_exit_nodes: {
            args: {},
            call: _safe(function() {
                let g = _require_running();
                if (g._gate) return g._gate;
                let js = g._json;
                let connected = !!(js != null && js.management != null && js.management.connected);
                if (!connected)
                    return ok({ exit_nodes: [], connected: false });
                let res = _collect_exit_nodes(g._state.bin_path);
                if (!res.ok)
                    return err(CODE.CLI_ERROR, res.message);
                return ok({ exit_nodes: res.exit_nodes, connected: true });
            }),
        },

        // **任何态** ok:true；preshared_key 只回 preshared_key_configured:boolean
        get_settings: {
            args: {},
            call: _safe(function() {
                let c = uci.cursor();
                let raw = c.get_all('netbird', 'settings') || {};
                return ok(sanitize_settings(raw));
            }),
        },

        // **任何态** ok:true；opkg 本地可用，不依赖 daemon
        get_package_versions: {
            args: {},
            call: _safe(function() {
                return ok(get_opkg_versions());
            }),
        },

        // get_auth_info — 改动 2：认证页预填用（纯读，任何态 ok:true）。
        //   management_url：展示用有效管理 URL，优先级 UCI management_url →
        //       config.json ManagementURL（Scheme://Host 重建，只读）→ ''。
        //   setup_key_hint：打码后的安装密钥提示（OPNsense 风格），无则 ''；
        //       绝不返回原始 key（原始 key 本就不入 UCI）。
        // ACL: 方法名已加入 read.ubus.luci.netbird（一字不差）。
        get_auth_info: {
            args: {},
            call: _safe(function() {
                let c = uci.cursor();
                let hint = c.get('netbird', 'settings', 'setup_key_hint');
                return ok({
                    management_url:  _resolve_display_mgmt_url(),
                    setup_key_hint:  (type(hint) == 'string') ? hint : '',
                    settings_pending: !!access(_NB_SETTINGS_PENDING, 'f'),
                    last_error:      (type(c.get('netbird', 'runtime', 'last_error')) == 'string') ? c.get('netbird', 'runtime', 'last_error') : '',
                });
            }),
        },

        // 仅 running 态（_require_running 闸）：从 status --json 顶层抽取连接概览精选字段。
        // 字段来源 0.72.4 status --json 顶层；缺失字段给保守默认。
        // ACL: 方法名已加入 read.ubus.luci.netbird（一字不差）。
        get_connection_info: {
            args: {},
            call: _safe(function() {
                let g = _require_running();
                if (g._gate) return g._gate;
                let js = g._json;

                let mgmt   = (js.management != null) ? js.management : {};
                let signal = (js.signal != null)     ? js.signal     : {};
                let relays = (js.relays != null)     ? js.relays     : {};
                let peers  = (js.peers != null)      ? js.peers      : {};

                return ok({
                    cliVersion:            js.cliVersion || '',
                    daemonVersion:         js.daemonVersion || '',
                    management: {
                        url:       mgmt.url || '',
                        connected: !!mgmt.connected,
                    },
                    signal: {
                        url:       signal.url || '',
                        connected: !!signal.connected,
                    },
                    relays: {
                        total:     (relays.total != null) ? relays.total : 0,
                        available: (relays.available != null) ? relays.available : 0,
                    },
                    netbirdIp:             js.netbirdIp || '',
                    netbirdIpv6:           js.netbirdIpv6 || '',
                    fqdn:                  js.fqdn || '',
                    usesKernelInterface:   !!js.usesKernelInterface,
                    quantumResistance:     !!js.quantumResistance,
                    lazyConnectionEnabled: !!js.lazyConnectionEnabled,
                    // forwardingRules 只在 0.38–0.80 的 status --json 里有（0.81 下线 ingress 端口转发时删掉了），
                    // 缺失时给 null 而不是 0，前端据此区分「没有这个字段」和「规则数为 0」。
                    forwardingRules:       (type(js.forwardingRules) == 'int' || type(js.forwardingRules) == 'double') ? js.forwardingRules : null,
                    networks:              js.networks || [],
                    profileName:           js.profileName || '',
                    peers: {
                        total:     (peers.total != null) ? peers.total : 0,
                        connected: (peers.connected != null) ? peers.connected : 0,
                    },
                });
            }),
        },

        // get_automation_status — OpenWRT 装配态（纯读 UCI，任何态 ok:true）。
        // 供 Network Tab 顶部显示：接口/zone 是否已创建、两向 forwarding 当前状态。
        // ACL: 方法名已加入 read.ubus.luci.netbird（一字不差）。
        preview_management: {
            args: { mode: '', local: '', tcp: '', echo: '', ports: '' },
            call: _safe(req => _management_plan(req, false)),
        },
        arm_management: {
            args: { path: '' },
            call: _safe(req => ok({ armed: loadfile(_LIB + '/management-rollback.uc')().arm(
                _fw_policy, req.args.ubus_rpc_session, req.args.path) })),
        },
        release_management: {
            args: { path: '' },
            call: _safe(function(req) {
                loadfile(_LIB + '/management-rollback.uc')().finish(req.args.ubus_rpc_session);
                return ok({ removed: _fw_policy.release(req.args.path) });
            }),
        },
        prepare_management: {
            args: { mode: '', local: '', tcp: '', echo: '', ports: '' },
            call: _safe(req => _management_plan(req, true)),
        },
        get_automation_status: {
            args: {},
            call: _safe(_do_get_automation_status),
        },

        // get_binary_info — 二进制来源概览（纯读，任何态 ok:true）。
        // 默认只回本地信息（active/configured source、release/opkg 版本+路径、running、arch、luci_app）；
        // args.check_remote=true 才拉 GitHub latest + opkg upgradable（「检测更新」按钮，避限流）。
        // ACL: 方法名已加入 read.ubus.luci.netbird（一字不差）。
        get_binary_info: {
            args: { check_remote: false, version: '', checksum: '', checksum_source: '', check_upgrade: false, manifest: '' },
            call: _safe(_do_get_binary_info),
        },

        // get_binary_update_progress — 二进制下载/安装进度（供版本页弹窗轮询）。
        // ACL: 方法名已加入 read.ubus.luci.netbird（一字不差）。
        get_binary_update_progress: {
            args: {},
            call: _safe(_do_get_binary_update_progress),
        },

        // check_luci_app_update — 检测 luci-app-netbird 自身包是否有新版本。
        // ACL: 方法名已加入 read.ubus.luci.netbird（一字不差）。
        check_luci_app_update: {
            args: {},
            call: _safe(_do_check_luci_app_update),
        },

        // ==== 17 write ====（ACL write.ubus.luci.netbird 对齐）— zone 设备直绑设计已移除 setup_network

        // do_up — 连接（拉起 WireGuard + 连管理端 + 建 P2P）。
        // args { management_url, setup_key } 均瞬时（setup_key 绝不入 UCI/backup）。
        // 流程：
        //   1. 解析 management_url（arg → UCI 回退 → null=用 daemon 现值）；非法 → invalid_input。
        //   2. 若 arg 传了合法 management_url：持久化到 UCI（非机密）。
        //   3. resolve_netbird_bin（未安装 → not_installed）。
        //   4. 组命令 netbird up --no-browser [--management-url..][--setup-key..]（全 shell_quote）。
        //   5. 有界认证命令 exec，返回后同步轮询 management.connected（轮询确认）。
        //   6. setup_key 局部变量用完置空；超时 → connect_failed。
        do_up: {
            args: { management_url: '', setup_key: '', caller: '' },
            call: _safe(_do_up),
        },

        // do_down — 仅断开当前会话，保留认证（与 do_logout 语义区别）。
        // 幂等：本就断开也算成功（netbird down 在未连态退 0 或可忽略错误）。
        do_down: {
            args: {},
            call: _safe(function() {
                let bin = resolve_netbird_bin();
                if (bin == null)
                    return err(CODE.NOT_INSTALLED, 'The netbird binary is not installed.');
                let r = _exec_short_verb(bin, 'down');
                // 幂等：down 即便因「本就断开」非零退出也视为成功；仅 popen 失败(-1)透传。
                if (r.code == -1)
                    return err(CODE.CLI_ERROR, r.stdout || 'netbird down failed');
                _set_desired_connected(false);
                _clear_runtime_error();
                return ok({ connected: false });
            }),
        },

        // do_reconnect — 重新连接（down → up，沿用已有身份）；返回值同 do_up。
        // 与 do_down 不同：全程保持 desired_connected=1（「重连」表达的是保持连接的意图）。
        do_reconnect: {
            args: {},
            call: _safe(_do_reconnect),
        },

        // do_login — 仅认证不拉起连接（与 do_up 区别）。
        // args { management_url, setup_key } 同 do_up 瞬时处理；不轮询 connected（login 不建连）。
        do_login: {
            args: { management_url: '', setup_key: '' },
            call: _safe(function(req) {
                let a = (req != null && req.args != null) ? req.args : (req || {});
                let arg_url = (type(a.management_url) == 'string') ? a.management_url : '';
                let setup_key = (type(a.setup_key) == 'string') ? a.setup_key : '';  // 瞬时

                let mr = _resolve_mgmt_url(arg_url);
                if (!mr.ok)
                    return err(CODE.INVALID_INPUT, mr.message);
                if (length(arg_url) > 0)
                    _persist_mgmt_url(arg_url);

                let bin = resolve_netbird_bin();
                if (bin == null)
                    return err(CODE.NOT_INSTALLED, 'The netbird binary is not installed.');

                let log_before = _recent_log_text(100);
                let r = _run_auth_cmd(bin, 'login', mr.url, setup_key, 4096);
                // 安全加固：若 CLI 把 setup_key 回显进 stdout，先脱敏再用于任何错误回传。
                if (length(setup_key) > 0 && r.stdout != null)
                    r.stdout = replace(r.stdout, setup_key, '***');

                if (r.code == 0) {
                    // 登录成功：存打码 hint（只存打码串，原始 key 用完即弃）。
                    if (length(setup_key) > 0)
                        _persist_setup_key_hint(setup_key);
                    setup_key = '';  // 立即清零瞬时密钥（密钥绝不入 UCI）
                    _clear_runtime_error();
                    // 应用设置需要连接意图为 1,否则 netbird-settings 只会把标记重新写回。
                    if (access(_NB_SETTINGS_PENDING, 'f'))
                        _set_desired_connected(true);
                    _apply_pending_settings();
                    return ok({ logged_in: true });
                }
                setup_key = '';  // 失败分支同样清零瞬时密钥（密钥绝不入 UCI）
                let immediate = _cli_immediate_error(r);
                if (immediate != null) {
                    _persist_runtime_error(immediate.message);
                    return err(CODE.CONNECT_FAILED, immediate.message, immediate.hint);
                }
                let auth = _auth_failure_from_attempt(r.stdout || '', log_before, _recent_log_text(100));
                if (auth != null) {
                    _exec_short_verb(bin, 'down');
                    _set_desired_connected(false);
                    _persist_runtime_error(auth.message);
                    return err(CODE.CONNECT_FAILED, auth.message, auth.hint);
                }
                _persist_runtime_error('Login failed before NetBird accepted the setup key.');
                return err(CODE.CONNECT_FAILED,
                    'Login failed before NetBird accepted the setup key.',
                    'Check the Logs tab for the last NetBird message, then try again.');
            }),
        },

        // do_logout — 完整登出：netbird down 后 netbird deregister（别名 logout）。
        // 会从管理端注销并删本地身份；与 do_down 语义不同（UI 必须区分）。
        // 注：deregister 后需重新用 setup-key 登录，不可仅靠 do_up 现有身份重连。
        //
        // args.local_only='1' — 本地身份清除兜底：deregister 必须管理服务器配合,服务器
        // 重建/不可达/已删本机时只会一直失败,旧身份卡死在设备上。此分支不调 deregister,
        // 改为 down → 停 daemon → 删本地 config.json → 重启 daemon(回到待登录态)。
        // 服务器端的 peer 记录不受影响,需用户在控制台自行删除(前端确认弹窗已说明)。
        // 注:config.json 的"只读"基线约束的是 read 方法(禁绕过 CLI 语义读状态);
        // 本分支是用户二次确认后的显式销毁动作,且删除前 daemon 已停,无一致性风险。
        do_logout: {
            args: { local_only: '' },
            call: _safe(function(req) {
                let a = (req != null && req.args != null) ? req.args : (req || {});
                let local_only = (type(a.local_only) == 'string' && a.local_only == '1');

                if (local_only) {
                    _set_desired_connected(false);
                    let bin = resolve_netbird_bin();
                    if (bin != null)
                        _exec_short_verb(bin, 'down');     // 幂等,断开在途连接,忽略非零
                    _run_init('stop');                     // 删配置前必须停 daemon(否则内存身份继续重连)
                    _wait_daemon_gone();                   // stop 是异步的,确认退出后再删,避免 daemon 退出时写回身份
                    let removed = _wipe_local_identity();
                    unlink(_NB_SETTINGS_APPLIED);           // daemon 配置随身份删除,下次须重新应用设置
                    if (removed < 0) {
                        _run_init('start');
                        return err(CODE.CLI_ERROR, 'Failed to remove the local NetBird configuration files.');
                    }
                    _run_init('start');                    // 拉回 daemon,页面回到待登录态
                    _clear_runtime_error();
                    return ok({ logged_out: true, local_only: true, removed_files: removed });
                }

                let bin = resolve_netbird_bin();
                if (bin == null)
                    return err(CODE.NOT_INSTALLED, 'The netbird binary is not installed.');
                _set_desired_connected(false);
                // 先 down（幂等，忽略非零）再 deregister
                _exec_short_verb(bin, 'down');
                let r = _exec_short_verb(bin, 'deregister');
                unlink(_NB_SETTINGS_APPLIED);   // 注销后 daemon 配置可能被重置,下次须重新应用设置
                if (r.code == -1)
                    return err(CODE.CLI_ERROR, r.stdout || 'netbird deregister failed');
                // deregister 非零分两种，绝不一概当成功（否则真失败也误报「本地身份已删除」误导用户）：
                //   (a) 本就无身份/已注销 → netbird 返 gRPC NotFound / "peer not found" / "not registered"
                //       （nb 0.66.2 实际输出: exit 1 "rpc error: code = NotFound desc = ... peer not found"）
                //       → 登出目标已达成，幂等成功；
                //   (b) 管理面不可达/认证失败/CLI 真错（connection refused / deadline / unauthenticated…）
                //       → 不匹配 NotFound 语义 → 透传错误。
                //   ⚠ 注意：**不能靠 probe_state 区分**——down+deregister 后 `netbird status` 文本不再
                //   报 NeedsLogin（某些版本 status 会变 'running'），状态判据失效（曾据此误报错误）。改按
                //   netbird 稳定错误语义（gRPC NotFound）**精确**白名单放行：只认 deregister 专有的
                //   `code = NotFound` / `peer not found` / `not registered`，**不碰泛化 "host not found"**
                //   （DNS 类管理面失败仍被正确报错）。不匹配仅退化为「重复注销显错误」（原 bug，无害），
                //   绝不把真失败误报成功（errs safe，假阳性纪律）。
                if (r.code != 0) {
                    let out = lc(r.stdout || '');
                    let idempotent = match(out, /code\s*=\s*notfound|peer not found|not registered|no such peer/);
                    if (!idempotent)
                        return err(CODE.CLI_ERROR,
                            'Deregister failed (rc=' + r.code + '): ' + (r.stdout || 'unknown error'));
                }
                _clear_runtime_error();
                return ok({ logged_out: true });
            }),
        },

        // do_enable_and_start — 启用并启动 daemon 写方法。
        // 决策树：
        //   step 1 running/needs_login 双 early-return（不调 init start；避免 false start_failed）
        //   step 2 not_installed → err NOT_INSTALLED
        //   step 3 service_disabled → _run_init('enable')；失败 err ENABLE_FAILED
        //   step 4 _run_init('start')；失败 err START_FAILED（不回滚已成功的 enable）
        //   step 5 重跑 probe_state()；running/needs_login 合法终态 ok + already:false；其他 err START_FAILED
        // 所有 init 子进程调用走 _run_init：白名单 + 5s timeout。
        do_enable_and_start: {
            args: {},
            call: _safe(function() {
                let st = probe_state();
                _ensure_helper_services();

                // step 1 — already running 或 needs_login 都短路（双 early-return）
                if (st.status == 'running' || st.status == 'needs_login') {
                    _mark_service_enabled();  // 修正主开关显示（服务实际在跑则 UCI 应为 '1'）
                    return ok({ state: st.status, already: true });
                }

                // step 2 — not_installed 直接拒
                if (st.status == 'not_installed')
                    return err(CODE.NOT_INSTALLED, 'The netbird binary is not installed.');

                // step 3 — service_disabled 先 enable
                if (st.status == 'service_disabled') {
                    let rc_en = _run_init('enable');
                    if (rc_en.code != 0)
                        return err(CODE.ENABLE_FAILED, rc_en.stderr || 'init enable returned a non-zero exit code');
                }

                // step 4 — start（service_stopped 或刚 enable 完）
                let rc_start = _run_init('start');
                if (rc_start.code != 0)
                    return err(CODE.START_FAILED, rc_start.stderr || 'init start returned a non-zero exit code');

                // step 5 — 重探测（running 或 needs_login 都算成功终态）
                let st2 = probe_state();
                if (st2.status == 'running' || st2.status == 'needs_login') {
                    _mark_service_enabled();  // 「启用并启动」成功 → UCI service_enabled=1，与设置页一致
                    return ok({ state: st2.status, already: false });
                }

                return err(CODE.START_FAILED, `post-start state: ${st2.status}`);
            }),
        },
        // OpenWRT 自动化（zone 直接绑定 netbird 设备，不建 network 接口）。幂等 named section,
        // 安全红线见各 _do_* 注释。注：zone 设备直绑设计已移除 setup_network（zone 直接 list device 绑定）。
        setup_firewall_zone:   { args: {},  call: _safe(_do_setup_firewall_zone) },
        setup_forwarding:      { args: { lan_to_netbird: false, netbird_to_lan: false }, call: _safe(_do_setup_forwarding) },
        // teardown_automation — setup_* 逆操作（删 zone+两条 forwarding，幂等，
        // 绝不碰 lan/wan，不杀 wtX 设备）。破坏性 → 前端二次确认。ACL: 已加入 write.ubus.luci.netbird。
        teardown_automation:   { args: {},  call: _safe(_do_teardown_automation) },

        // update_binary — 下载官方/镜像 release 二进制,校验(sha256/ELF/arch/可执行)后装到
        // _NB_REL_BIN（绝不直写 /usr/bin/netbird）；备份+失败还原。args.url 空=GitHub latest。
        // ACL: 方法名已加入 write.ubus.luci.netbird（一字不差）。
        update_binary:         { args: { url: '', checksum: '' },  call: _safe(_do_update_binary) },
        // start_binary_update — 为 LuCI 前端启动独立后台 worker 跑 update_binary,让 rpcd 可继续响应
        // 进度轮询/停止按钮。ACL: 方法名已加入 write.ubus.luci.netbird（一字不差）。
        start_binary_update:   { args: { url: '', checksum: '' },  call: _safe(_do_start_binary_update) },
        // cancel_binary_update — 请求停止当前二进制下载。下载器看到取消文件后清理并返回 download_canceled。
        // ACL: 方法名已加入 write.ubus.luci.netbird（一字不差）。
        cancel_binary_update:  { args: {}, call: _safe(_do_cancel_binary_update) },
        // set_binary_source — 切换 daemon 运行的二进制来源(release/opkg/custom;custom 带 version);
        // 破坏性 → 前端确认。ACL: 方法名已加入 write.ubus.luci.netbird（一字不差）。
        set_binary_source:     { args: { source: '', version: '', checksum: '', repair: false }, call: _safe(_do_set_binary_source) },
        // delete_custom_binary — 删非 active 的自定义下载版本(多版本盘面清理)。
        // ACL: 方法名已加入 write.ubus.luci.netbird（一字不差）。
        delete_custom_binary:  { args: { version: '' }, call: _safe(_do_delete_custom_binary) },
        // update_luci_app — 从 luci-app-netbird.okk.sh 对应 OpenWrt 系列目录下载并安装 LuCI 包。
        // ACL: 方法名已加入 write.ubus.luci.netbird（一字不差）。
        update_luci_app:       { args: {}, call: _safe(_do_update_luci_app) },

        // install_iface_backend — 高置信缺 WG+TUN 时一键装 kmod-wireguard（优先）/ kmod-tun。
        // 装完复验 probe_iface_backend；失败原样回传包管理器输出。ACL: write 段已同步。
        install_iface_backend: { args: {}, call: _safe(_do_install_iface_backend) },

        // select_exit_node — 切换/关闭 exit node。args.id：目标 exit node ID，'' = 关闭。
        // 流程：白名单校验（目标必须在当前 list 的 exit node 集内，任意字符串到不了 CLI）
        //   → 先 deselect 其余全部 exit node → 再 select -a 目标 → 回读最终态返回。
        // 先 deselect 后 select 的显式互斥不依赖上游版本：0.74 的 daemon 侧互斥只在
        // network map 对账时生效（select 当下不强制），更旧版本完全没有互斥逻辑。
        // 关闭（id=''）对全部 exit node 记显式 deselect，管理端 auto-apply 不会再压回来。
        // ACL: 方法名已加入 write.ubus.luci.netbird（一字不差）。
        select_exit_node: {
            args: { id: '' },
            call: _safe(function(req) {
                let a = (req != null && req.args != null) ? req.args : (req || {});
                let id = (type(a.id) == 'string') ? trim(a.id) : '';
                // 防御性拒绝：超长、控制字符、CLI 保留关键字 'all'（唯一参数时被
                // 解释为全选/全清）。'-' 开头的 id 无需拒绝——_exec_networks 用 `--`
                // 终止 flag 解析后可安全透传（与 list 白名单口径一致）。
                if (length(id) > 256 || index(id, '\n') >= 0 || index(id, '\r') >= 0 || id == 'all')
                    return err(CODE.INVALID_INPUT, 'Invalid exit node id.');

                let g = _require_running();
                if (g._gate) return g._gate;
                let js = g._json;
                if (!(js != null && js.management != null && js.management.connected))
                    return err(CODE.CLI_ERROR, 'NetBird is not connected to the management server.');

                let bin = g._state.bin_path;
                let res = _collect_exit_nodes(bin);
                if (!res.ok)
                    return err(CODE.CLI_ERROR, res.message);

                let target = null;
                let others = [];
                for (let n in res.exit_nodes) {
                    if (length(id) > 0 && n.id == id)
                        target = n;
                    else
                        push(others, n.id);
                }
                if (length(id) > 0 && target == null)
                    return err(CODE.INVALID_INPUT, `Exit node not found: ${id}`);

                if (length(others) > 0) {
                    let rd = _exec_networks(bin, 'deselect', others, false);
                    if (rd.code != 0)
                        return err(CODE.CLI_ERROR, trim(rd.stdout) || 'netbird networks deselect failed');
                }
                if (target != null) {
                    let rs = _exec_networks(bin, 'select', [ id ], true);
                    // deselect 已生效而 select 失败时,净效果是"全部关闭"而非维持原状,
                    // 错误信息须提示核对当前状态,避免用户以为切换前的节点还开着。
                    if (rs.code != 0)
                        return err(CODE.CLI_ERROR,
                            (trim(rs.stdout) || 'netbird networks select failed') +
                            ' (other exit nodes may already be deselected; check the current state)');
                }

                // 选择已在 daemon 生效 → 持久化到 UCI(id 空=清除),供重启后恢复。
                // 放在回读之前:回读只影响返回值,失败不该丢掉已生效选择的持久化。
                _persist_exit_node(id);

                // 回读 daemon 实际状态返回（不回显期望值），前端据此原地刷新。
                let after = _collect_exit_nodes(bin);
                if (!after.ok)
                    return err(CODE.CLI_ERROR, after.message);
                return ok({ exit_nodes: after.exit_nodes });
            }),
        },

        // restore_exit_node — 恢复 UCI 持久化的 exit node 选择(watchdog 专用,UI 不调,
        // 不进 acl.d——watchdog 以 root 走本机 ubus,不经 rpcd session ACL)。
        // 幂等;所有业务结果都走 ok 信封的 result 字段(shell 侧 case 好解析):
        //   not-configured   UCI 无选择(终态)
        //   not-connected    daemon 未运行/未连上管理端(调用方下轮重试)
        //   already-selected 目标已选中且无其他 exit node 选中(终态)
        //   restored         本次恢复成功(终态)
        //   not-found        目标不在当前 exit node 列表(管理端已删该路由;终态,
        //                    绝不选择列表外 id——白名单口径与 select_exit_node 一致)
        //   error            list/deselect/select 失败(message 带原因;调用方下轮重试)
        restore_exit_node: {
            args: {},
            call: _safe(function() {
                let c = uci.cursor();
                let want = c.get('netbird', 'settings', 'exit_node');
                want = (type(want) == 'string') ? trim(want) : '';
                if (length(want) == 0)
                    return ok({ result: 'not-configured' });
                // 防御同 select_exit_node:超长/控制字符/CLI 保留字 'all' 不进 CLI。
                if (length(want) > 256 || index(want, '\n') >= 0 || index(want, '\r') >= 0 || want == 'all')
                    return ok({ result: 'not-found', exit_node: want });

                let g = _require_running();
                if (g._gate)
                    return ok({ result: 'not-connected' });
                let js = g._json;
                if (!(js != null && js.management != null && js.management.connected))
                    return ok({ result: 'not-connected' });

                let bin = g._state.bin_path;
                let res = _collect_exit_nodes(bin);
                if (!res.ok)
                    return ok({ result: 'error', message: res.message });

                let target = null;
                let others = [];
                let others_selected = false;
                for (let n in res.exit_nodes) {
                    if (n.id == want) {
                        target = n;
                    } else {
                        push(others, n.id);
                        if (n.selected)
                            others_selected = true;
                    }
                }
                if (target == null)
                    return ok({ result: 'not-found', exit_node: want });
                if (target.selected && !others_selected)
                    return ok({ result: 'already-selected', exit_node: want });

                // 与 select_exit_node 同序:先显式 deselect 其余(压住管理端 auto-apply),
                // 再 select -a 目标,最后回读确认。
                if (length(others) > 0) {
                    let rd = _exec_networks(bin, 'deselect', others, false);
                    if (rd.code != 0)
                        return ok({ result: 'error', message: trim(rd.stdout) || 'netbird networks deselect failed' });
                }
                let rs = _exec_networks(bin, 'select', [ want ], true);
                if (rs.code != 0)
                    return ok({ result: 'error', message: trim(rs.stdout) || 'netbird networks select failed' });

                let after = _collect_exit_nodes(bin);
                if (after.ok) {
                    for (let n in after.exit_nodes) {
                        if (n.id == want && n.selected)
                            return ok({ result: 'restored', exit_node: want });
                    }
                }
                return ok({ result: 'error', message: 'exit node selection did not take effect' });
            }),
        },
    },
};

let methods = services['luci.netbird'];
for (let action in ['do_up', 'do_down', 'do_reconnect', 'do_login', 'do_logout', 'do_enable_and_start'])
    methods[action].call = _client_action(methods[action].call);
return services;
