// SPDX-License-Identifier: Apache-2.0
// Private L4 helper staging the cross-mode Cocos2d overlay and optional watermark Python hook.
// Dispatched via MainActivity.nativeJsCall after Engine Ready and refreshed upon entering a world.
#pragma once

#include "nemc/common/runtime_paths.hpp"
#include "runtime/world_entry.hpp"

#include <filesystem>
#include <ostream>

namespace nemc::runtime::detail {

inline std::filesystem::path StageRuntimeHookScript(const RuntimePaths& paths,
                                                    bool hide_dev_watermark) {
    return WriteStagedScript(paths, "nemc_runtime_hooks.py", [&](std::ostream& ofs) {
        ofs << R"py(import sys
_nemc_ov = {'last': None, 'mouse': False, 'rfn': None, 'scanned': False}
_nemc_toast_cls = None
for _tm in ('gui_2d.ui.common.CommonToast', 'gui_2d.ui.common.toast.CommonToast'):
    try:
        _nemc_toast_cls = getattr(__import__(_tm, fromlist=['CommonToast']), 'CommonToast', None)
        if _nemc_toast_cls is not None: break
    except Exception: pass
def _nemc_is_modal_ingame_gui(g):
    if g is None: return False
    if _nemc_toast_cls is not None and isinstance(g, _nemc_toast_cls): return False
    _stk_cls = [getattr(g, '__class__', type(g))]
    _seen = set()
    while _stk_cls:
        _c = _stk_cls.pop()
        if _c in _seen: continue
        _seen.add(_c)
        _cn = getattr(_c, '__name__', '')
        if 'Toast' in _cn or 'WaterMark' in _cn or 'CommonUserInfo' in _cn:
            return False
        _stk_cls.extend(getattr(_c, '__bases__', ()))
    _iv = getattr(g, 'is_valid', None)
    if callable(_iv):
        try:
            if not _iv(): return False
        except Exception: return False
    if not bool(getattr(g, 'visible', True)): return False
    _gs = getattr(g, 'get_soul', None)
    if callable(_gs):
        try:
            _s = _gs()
            if _s is not None and callable(getattr(_s, 'isVisible', None)) and not _s.isVisible():
                return False
        except Exception: pass
    return True
def _nemc_notify_overlay(active):
    v = bool(active)
    if _nemc_ov['last'] is v: return
    _nemc_ov['last'] = v
    if not v:
        try:
            import MUI
            if hasattr(MUI, 'SetCocosUIHasFocus'): MUI.SetCocosUIHasFocus(False)
        except Exception: pass
    if not _nemc_ov['scanned']:
        _nemc_ov['scanned'] = True
        for _m in list(sys.modules.values()):
            _fn = getattr(_m, 'record_script_runtime_info', None) or getattr(_m, 'set_runtime_msg', None)
            if callable(_fn):
                _nemc_ov['rfn'] = _fn
                break
    if _nemc_ov['rfn'] is not None:
        try: _nemc_ov['rfn']('cocos_overlay', '1' if v else '0')
        except TypeError:
            try: _nemc_ov['rfn']('nemc_cocos_overlay=' + ('1' if v else '0'))
            except Exception: pass
        except Exception: pass
def _nemc_sync_overlay(um):
    try:
        _stk = getattr(um, 'ingame_ui_stack', None)
        _has_modal = any(_nemc_is_modal_ingame_gui(_x) for _x in (_stk or ()))
        if not _has_modal:
            _nemc_ov['mouse'] = False
        _nemc_notify_overlay(_has_modal)
    except Exception: pass
try:
    from gui_2d.manager.DeviceInputManager import DeviceInputManager as _DIM
    if not getattr(_DIM, '_nemc_ov_hooked', False) and hasattr(_DIM, 'switch_game_mouse_mode'):
        _orig_sw = _DIM.switch_game_mouse_mode
        def _w_sw(self, flag, *a, **kw):
            _nemc_ov['mouse'] = bool(flag)
            if flag:
                _nemc_notify_overlay(True)
            else:
                _um = None
                for _gn in ('gui_2d.GUI', 'GUI'):
                    _gm = sys.modules.get(_gn)
                    if _gm is not None and getattr(_gm, 'ui_mgr', None) is not None:
                        _um = _gm.ui_mgr
                        break
                if _um is not None: _nemc_sync_overlay(_um)
                else: _nemc_notify_overlay(False)
            return _orig_sw(self, flag, *a, **kw)
        _DIM.switch_game_mouse_mode = _w_sw
        _DIM._nemc_ov_hooked = True
except Exception: pass
try:
    from gui_2d.manager.UIManager import UIManager as _UM
    if not getattr(_UM, '_nemc_ov_hooked', False):
        for _mn in ('get_or_create_gui', 'show_gui', 'hide_gui', 'unload_gui', 'close_all_ingame_ui_stack', 'set_ui_visible'):
            _orig = getattr(_UM, _mn, None)
            if callable(_orig):
                def _mk(_f):
                    def _w(self, *a, **kw):
                        _r = _f(self, *a, **kw)
                        _nemc_sync_overlay(self)
                        return _r
                    return _w
                setattr(_UM, _mn, _mk(_orig))
        _UM._nemc_ov_hooked = True
except Exception: pass
)py";
        if (hide_dev_watermark) {
            ofs << R"py(def _nemc_hide_wm():
    try:
        import common.game as _cg
        _cli = _cg.GetClient()
        if _cli is not None:
            _cli.mWaterMark = False
            _wm = getattr(_cli, 'waterMarkNode', None)
            if _wm is not None and hasattr(_wm, 'SetScreenVisible'): _wm.SetScreenVisible(False)
    except Exception: pass
    try:
        from mod.client.clientApp import ClientApp as _CA
        if not getattr(_CA, '_nemc_wm_hooked', False):
            _orig_ui = getattr(_CA, 'UiInitFinished', None)
            if callable(_orig_ui):
                def _w_ui(self, *a, **kw):
                    self.mWaterMark = False
                    _r = _orig_ui(self, *a, **kw)
                    _wm = getattr(self, 'waterMarkNode', None)
                    if _wm is not None and hasattr(_wm, 'SetScreenVisible'): _wm.SetScreenVisible(False)
                    return _r
                _CA.UiInitFinished = _w_ui
            _CA._nemc_wm_hooked = True
    except Exception: pass
_nemc_hide_wm()
)py";
        }
    });
}

} // namespace nemc::runtime::detail
