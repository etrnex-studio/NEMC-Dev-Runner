// SPDX-License-Identifier: Apache-2.0
// Private L4 Python 2.7 script builders for offline launcher update dismissal and gui_2d bootstrap.
// Included by world_entry.hpp to keep world staging modular and strictly under the 350-line budget.
#pragma once

#include <ostream>

namespace nemc::runtime::detail {

// Emits 4 idempotent try/except blocks suppressing offline launcher update/retry overlays
// without ever hiding gui_2d's BaseScene or suppressing non-update in-game GUI.message_box_mgr tips.
inline void AppendDismissLauncherUpdateUiPy(std::ostream& ofs) {
    ofs << R"py(try:
    import MUI
    if hasattr(MUI, 'EnableRenderLoadingScreen'):
        MUI.EnableRenderLoadingScreen(False)
        log.append('mui_loading_off=True')
except Exception as e:
    log.append('mui_err=' + repr(e))
try:
    import launcher.launcher as _ll
    _ll.show_patch_loading_ui = lambda *a, **kw: None
    _ll.show_tip_window = lambda *a, **kw: None
    for _attr in ('loading_ui', 'patch_tip_window'):
        _ui = getattr(_ll, _attr, None)
        if _ui is not None:
            if hasattr(_ui, 'destroy'): _ui.destroy()
            elif hasattr(_ui, 'removeFromParent'): _ui.removeFromParent()
            setattr(_ll, _attr, None)
            log.append(_attr + '_destroyed=True')
except Exception as e:
    log.append('launcher_ui_err=' + repr(e))
try:
    import launcher.launcher as _ll
    def _hide_launcher_scene():
        _bs = getattr(_ll, 'base_scene', None)
        if _bs is not None and hasattr(_bs, 'setVisible') and (not hasattr(_bs, 'getName') or _bs.getName() == 'launcher_scene'):
            _bs.setVisible(False)
            log.append('base_scene_hidden=True')
        try:
            import CocosUI
            _d = CocosUI.cc.Director.getInstance()
            _sc = _d.getRunningScene() if _d is not None else None
            if _sc is not None and hasattr(_sc, 'getName') and _sc.getName() == 'launcher_scene':
                _sc.setVisible(False)
                log.append('launcher_scene_hidden=True')
        except Exception:
            pass
    if hasattr(_ll, 'start_login_progress') and not getattr(_ll, '_nemc_q1_start_wrapped', False):
        def _make_q1_start(_orig, _hide):
            def _nemc_q1_start(*a, **kw):
                _r = _orig(*a, **kw)
                try: _hide()
                except Exception: pass
                return _r
            return _nemc_q1_start
        _ll.start_login_progress = _make_q1_start(_ll.start_login_progress, _hide_launcher_scene)
        _ll._nemc_q1_start_wrapped = True
        log.append('start_login_wrapped=True')
    _hide_launcher_scene()
except Exception as e:
    log.append('launcher_scene_err=' + repr(e))
try:
    import engine_notify_handler_auto as _enha, launcher.launcher as _ll
    if not getattr(_enha, '_nemc_q1_fail_wrapped', False):
        if hasattr(_enha, 'EngineNotifyHandlerAuto'):
            _enha.EngineNotifyHandlerAuto.ev_login_stage_fail = lambda *a, **kw: None
        if hasattr(_enha, 'ev_login_stage_fail'):
            _enha.ev_login_stage_fail = lambda *a, **kw: None
        _enha._nemc_q1_fail_wrapped = True
    if hasattr(_enha, 'show_tip_window') and not getattr(_enha, '_nemc_q1_tip_wrapped', False):
        def _make_q1_tip(_orig, _mod):
            def _as_u8(v):
                try:
                    if isinstance(v, unicode): return v.encode('utf-8', 'ignore')
                except NameError: pass
                return v if isinstance(v, str) else ''
            def _nemc_q1_tip(*a, **kw):
                if not getattr(_mod, 'launch_finished', False): return None
                _vals = list(a) + list(kw.values())
                if any(getattr(x, '__name__', '') in ('on_click_retry_login_fail', 'reload_app') for x in _vals): return None
                _txt = ' '.join(_as_u8(x) for x in _vals)
                if '\xe8\xbf\x9e\xe6\x8e\xa5\xe6\x9c\x8d\xe5\x8a\xa1\xe5\x99\xa8\xe5\xa4\xb1\xe8\xb4\xa5' in _txt or ('\xe6\x9b\xb4\xe6\x96\xb0' in _txt and '\xe9\x87\x8d\xe8\xaf\x95' in _txt):
                    return None
                return _orig(*a, **kw)
            return _nemc_q1_tip
        _enha.show_tip_window = _make_q1_tip(_enha.show_tip_window, _ll)
        _enha._nemc_q1_tip_wrapped = True
        log.append('enha_tip_wrapped=True')
except Exception as e:
    log.append('enha_tip_err=' + repr(e))
)py";
}

inline void AppendOfflineCocosGuiBootstrapPy(std::ostream& ofs, bool hide_dev_watermark = false) {
    ofs << "_nemc_hide_wm = " << (hide_dev_watermark ? "True" : "False") << "\n";
    ofs << R"py(def _nemc_import(*names):
    for _n in names:
        try: return __import__(_n, fromlist=['*'])
        except Exception: pass
    return None
def _nemc_is_offline_blocked_host(val):
    try: _s = str(val or '').lower()
    except Exception: return False
    if not _s: return False
    for _k in ('drpf', 'server-time', 'setting.json'):
        if _k in _s: return True
    if '127.0.0.1' in _s or 'localhost' in _s or '::1' in _s: return False
    for _k in ('netease.com', '163.com', 'http://', 'https://'):
        if _k in _s: return True
    return False
def _nemc_q2_slim_offline_net(_gui=None):
    try:
        import sys as _sys
        _noop = lambda *a, **kw: None
        for _mn in ('drpf', 'common.drpf', 'gui_2d.drpf', 'gui_2d.manager.drpf',
                    'framework.drpf', 'launcher.drpf', 'minecraft.drpf', 'drpf_log'):
            _m = _sys.modules.get(_mn) or _nemc_import(_mn)
            if _m is None: continue
            for _fn in ('send', 'report', 'upload', 'post', 'log', 'log_event', 'tick', 'update', 'start', 'flush'):
                if callable(getattr(_m, _fn, None)): setattr(_m, _fn, _noop)
        for _mn in ('urllib2', 'httplib'):
            _m = _nemc_import(_mn)
            if _m is None or getattr(_m, '_nemc_offline_guard', False): continue
            if _mn == 'urllib2' and callable(getattr(_m, 'urlopen', None)):
                _orig_uo = _m.urlopen
                def _mk_uo(_f):
                    def _w_uo(url, *a, **kw):
                        _u = getattr(url, 'get_full_url', lambda: url)()
                        if _nemc_is_offline_blocked_host(_u): raise IOError('offline_skip_lobby')
                        return _f(url, *a, **kw)
                    return _w_uo
                _m.urlopen = _mk_uo(_orig_uo)
            elif _mn == 'httplib':
                for _cn in ('HTTPConnection', 'HTTPSConnection'):
                    _cls = getattr(_m, _cn, None)
                    _oc = getattr(_cls, 'connect', None) if _cls is not None else None
                    if callable(_oc):
                        def _mk_conn(_f):
                            def _w_conn(self, *a, **kw):
                                if _nemc_is_offline_blocked_host(getattr(self, 'host', '')):
                                    raise IOError('offline_skip_lobby')
                                return _f(self, *a, **kw)
                            return _w_conn
                        _cls.connect = _mk_conn(_oc)
            _m._nemc_offline_guard = True
        for _mn in ('gui_2d.http_client', 'gui_2d.network.http_client', 'framework.http_client',
                    'common.http_client', 'launcher.http_util', 'httpclient', 'http_request',
                    'gui_2d.manager.server_time_mgr', 'gui_2d.server_time', 'launcher.server_time'):
            _m = _sys.modules.get(_mn) or _nemc_import(_mn)
            if _m is None or getattr(_m, '_nemc_offline_guard', False): continue
            for _fn in ('request', 'get', 'post', 'async_request', 'send_request', 'http_get', 'http_post',
                        'fetch', 'sync_server_time', 'request_server_time', 'fetch_setting', 'request_setting'):
                _of = getattr(_m, _fn, None)
                if callable(_of):
                    def _mk_hf(_f):
                        def _w_hf(*a, **kw):
                            if any(_nemc_is_offline_blocked_host(x) for x in a) or _nemc_is_offline_blocked_host(kw.get('url', '')):
                                return None
                            return _f(*a, **kw)
                        return _w_hf
                    setattr(_m, _fn, _mk_hf(_of))
            _m._nemc_offline_guard = True
        try:
            import CocosUI as _cui
            _hc = getattr(getattr(getattr(_cui, 'cc', None), 'network', None), 'HttpClient', None)
            if _hc is not None and callable(getattr(_hc, 'getInstance', None)):
                _inst = _hc.getInstance()
                if _inst is not None and not getattr(_inst, '_nemc_offline_guard', False):
                    for _fn in ('send', 'sendImmediate'):
                        if callable(getattr(_inst, _fn, None)): setattr(_inst, _fn, _noop)
                    _inst._nemc_offline_guard = True
        except Exception: pass
        if _gui is not None:
            _bg_mgrs = ('drpf_mgr', 'time_mgr', 'server_time_mgr', 'http_mgr', 'net_mgr', 'net_status_mgr',
                        'network_mgr', 'notice_mgr', 'red_point_mgr', 'update_mgr', 'report_mgr', 'chat_mgr',
                        'social_mgr', 'voice_mgr', 'mail_mgr', 'activity_mgr', 'ad_mgr', 'recommend_mgr',
                        'store_mgr', 'resource_center_mgr', 'download_mgr', 'device_mgr', 'system_info_mgr')
            for _attr in _bg_mgrs:
                _mgr = getattr(_gui, _attr, None)
                if _mgr is None or getattr(_mgr, '_nemc_offline_slimmed', False): continue
                for _stop in ('stop', 'cancel', 'unschedule', 'pause', 'clear_timers', 'stop_timer'):
                    _sfn = getattr(_mgr, _stop, None)
                    if callable(_sfn):
                        try: _sfn()
                        except Exception: pass
                for _tick in ('tick', 'update', 'poll', 'refresh', 'sync_server_time', 'request_server_time',
                              'fetch_setting', 'request_setting', 'send_drpf', 'report', 'check_network'):
                    if callable(getattr(_mgr, _tick, None)):
                        try: setattr(_mgr, _tick, _noop)
                        except Exception: pass
                try: _mgr._nemc_offline_slimmed = True
                except Exception: pass
    except Exception:
        log.append('q2_slim_exc=' + traceback.format_exc())
def _nemc_q2_restore_uid(_gui):
    try:
        import player_info as _pi
        for _sn in ('setting', 'minecraft.setting'):
            _sm = _nemc_import(_sn)
            if _sm and hasattr(_sm, 'get_login_uid') and not getattr(_sm, '_nemc_uid_wrapped', False):
                def _make_uid(_orig, _p):
                    def _w(*a, **kw):
                        _u = _orig(*a, **kw)
                        return _u if _u else (_p.instance.get_uid() if hasattr(_p, 'instance') else '')
                    return _w
                _sm.get_login_uid = _make_uid(_sm.get_login_uid, _pi)
                _sm._nemc_uid_wrapped = True
        _uic = _nemc_import('gui_2d.ui.ui_const', 'ui_const')
        if _gui and _uic and hasattr(_gui, 'ui_mgr'):
            if _nemc_hide_wm:
                if hasattr(_gui.ui_mgr, 'hide_gui'): _gui.ui_mgr.hide_gui(_uic.USER_INFO_WATER_MARK)
            else:
                _gui.ui_mgr.show_gui(_uic.USER_INFO_WATER_MARK)
    except Exception:
        log.append('q2_uid_exc=' + traceback.format_exc())
def _nemc_q2_enter_battle(lid, name):
    try:
        _gui = _nemc_import('gui_2d.GUI', 'GUI')
        _mgc = _nemc_import('mc_game_ctrl', 'gui_2d.manager.mc_game_ctrl')
        _igt = getattr(_mgc, 'InGameType', None) or getattr(_nemc_import('gui_2d.const.game_const', 'gui_2d.game_const', 'minecraft.const'), 'InGameType', None)
        _single = getattr(_igt, 'Single', 1)
        if _mgc and hasattr(_mgc, 'instance'):
            _mgc.instance.is_in_single_game = True
            _mgc.instance._cur_game_type = _single
            _mgc.instance._cur_game_info = {'level': lid, 'name': name, 'gameType': _single}
        if _gui:
            if getattr(_gui, 'game_mgr', None) is not None: _gui.game_mgr.game_type = _single
            if getattr(_gui, 'login_mgr', None) is not None: _gui.login_mgr.switch_to_battle()
            if getattr(_gui, 'ui_mgr', None) is not None: _gui.ui_mgr.set_ui_visible(False)
            _nemc_q2_slim_offline_net(_gui)
        try:
            import launcher.launcher as _ll
            for _fn in ('check_network', 'update_network_status', 'poll_server_time'):
                if callable(getattr(_ll, _fn, None)): setattr(_ll, _fn, lambda *a, **kw: None)
        except Exception: pass
        log.append('q2_battle_ok=True')
    except Exception:
        log.append('q2_battle_exc=' + traceback.format_exc())
def _nemc_q2_bootstrap():
    try:
        import launcher.launcher as _ll
        if getattr(_ll, '_nemc_q2_done', False): return True
        _ll._nemc_q2_done = True
        _nemc_q2_slim_offline_net()
        import application
        if hasattr(application, 'instance') and hasattr(application.instance, 'InitOfflinePlayer'):
            application.instance.InitOfflinePlayer('10001', 'DevPlayer')
        import engine_notify_handler
        if hasattr(engine_notify_handler, 'instance') and hasattr(engine_notify_handler.instance, 'set_offline_start'):
            engine_notify_handler.instance.set_offline_start('1')
        from gui_2d.game_state.LoginManager import LoginManager as _LM
        _LM.switch_to_idle = lambda self, auto_login=False: None
        import gui_2d.ui_main as _uim
        _uim.init()
        _ll.launch_finished = True
        _gui = _nemc_import('gui_2d.GUI', 'GUI')
        _nemc_q2_slim_offline_net(_gui)
        _nemc_q2_restore_uid(_gui)
        log.append('q2_offline_gui_ok=True')
        return True
    except Exception:
        log.append('q2_offline_gui_exc=' + traceback.format_exc())
        return False
)py";
}

} // namespace nemc::runtime::detail
