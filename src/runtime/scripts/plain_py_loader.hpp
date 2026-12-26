// SPDX-License-Identifier: Apache-2.0
// Private L4 helper staging early Python 2.7 plain-.py importer, offline Mod Settings, and Safaia.
// Dispatched at Engine Ready before world entry so plain-.py packs load cleanly on 1st world load.
#pragma once

#include "nemc/common/runtime_paths.hpp"
#include "runtime/world_entry.hpp"

#include <cstdint>
#include <filesystem>
#include <ostream>
#include <string_view>

namespace nemc::runtime::detail {

inline void AppendPlainPyLoaderPy(std::ostream& ofs) {
    ofs << R"py(import imp, os, sys
class _DevPlainPyModuleLoader(object):
    def __init__(self, fp, is_pkg, pkg_dir):
        self._fp = fp
        self._is_pkg = is_pkg
        self._pkg_dir = pkg_dir
    def is_package(self, fullname):
        return self._is_pkg
    def get_source(self, fullname):
        with open(self._fp, 'rb') as _f: return _f.read()
    def load_module(self, fullname):
        is_reload = fullname in sys.modules
        mod = sys.modules[fullname] if is_reload else imp.new_module(fullname)
        mod.__file__ = self._fp
        mod.__loader__ = self
        if self._is_pkg:
            mod.__path__ = [self._pkg_dir]
            mod.__package__ = fullname
        else:
            mod.__package__ = fullname.rpartition('.')[0]
        sys.modules[fullname] = mod
        if isinstance(getattr(sys, 'module_paths', None), dict):
            sys.module_paths[self._fp] = self._fp
        try:
            with open(self._fp, 'rb') as _f: src = _f.read()
            if src.startswith('\xef\xbb\xbf'): src = src[3:]
            src = src.replace('\r\n', '\n').replace('\r', '\n')
            if src and not src.endswith('\n'): src += '\n'
            code = compile(src, self._fp, 'exec')
            exec code in mod.__dict__
        except Exception:
            if not is_reload: sys.modules.pop(fullname, None)
            raise
        return mod
class _DevPlainPyImporter(object):
    def __init__(self, path):
        if not isinstance(path, basestring) or not os.path.isdir(path):
            raise ImportError(path)
        self.path = path
        self._norm = path.rstrip('/\\') + '/'
        self._mcs = None
        self._mcs_tried = False
        try:
            import redirect
            self._mcs_tried = True
            _mi = getattr(redirect, 'McpImporter', None)
            if _mi is not None: self._mcs = _mi(self._norm)
        except Exception: pass
    def _candidate_dirs(self, fullname, path):
        dirs = []
        if path:
            for _d in path:
                if isinstance(_d, basestring) and _d and os.path.isdir(_d) and _d not in dirs:
                    dirs.append(_d)
        if '.' in fullname:
            _parts = fullname.split('.')[:-1]
            _sub = os.path.join(self.path, *_parts)
            if os.path.basename(self.path.rstrip('/\\')) == _parts[-1]:
                if self.path not in dirs: dirs.append(self.path)
                if os.path.isdir(_sub) and _sub not in dirs: dirs.append(_sub)
            else:
                if os.path.isdir(_sub) and _sub not in dirs: dirs.append(_sub)
                if self.path not in dirs: dirs.append(self.path)
        elif self.path not in dirs:
            dirs.append(self.path)
        return dirs
    def _locate(self, fullname, path=None):
        tail = fullname.rsplit('.', 1)[-1]
        for _base in self._candidate_dirs(fullname, path):
            pkg_dir = os.path.join(_base, tail)
            pkg_init = os.path.join(pkg_dir, '__init__.py')
            if os.path.isfile(pkg_init): return pkg_init, True, pkg_dir
            mod_file = os.path.join(_base, tail + '.py')
            if os.path.isfile(mod_file): return mod_file, False, _base
        return None, False, None
    def find_module(self, fullname, path=None):
        if not self._mcs_tried and 'redirect' in sys.modules:
            self._mcs_tried = True
            try:
                _mi = getattr(sys.modules['redirect'], 'McpImporter', None)
                if _mi is not None: self._mcs = _mi(self._norm)
            except Exception: pass
        if self._mcs is not None:
            try:
                _ldr = self._mcs.find_module(fullname, path)
                if _ldr is not None: return _ldr
            except Exception: pass
        fp, is_pkg, pkg_dir = self._locate(fullname, path)
        return _DevPlainPyModuleLoader(fp, is_pkg, pkg_dir) if fp is not None else None
if not any(getattr(_h, '__name__', '') == '_DevPlainPyImporter' for _h in sys.path_hooks):
    sys.path_hooks.insert(0, _DevPlainPyImporter)
    for _k in list(sys.path_importer_cache.keys()):
        if isinstance(_k, basestring) and os.path.isdir(_k):
            sys.path_importer_cache.pop(_k, None)
def _nemc_iid_from_path(p):
    if not isinstance(p, basestring) or not p: return ''
    parts = [x for x in p.replace('\\', '/').split('/') if x]
    anchors = ('behavior_packs', 'resource_packs', 'development_behavior_packs', 'development_resource_packs')
    for idx, seg in enumerate(parts):
        if seg in anchors and idx + 1 < len(parts): return parts[idx + 1]
    for seg in parts:
        if len(seg) >= 10 and seg.isdigit(): return seg
    return parts[-1] if parts else ''
def _nemc_is_windows():
    for _gm in ('common.game_ruler', 'mod.common.game_ruler', 'game_ruler'):
        try:
            _m = __import__(_gm, fromlist=['is_windows'])
            if callable(getattr(_m, 'is_windows', None)): return bool(_m.is_windows())
        except Exception: pass
    return False
def _nemc_is_server_mod():
    for _cm in ('common.gameConfig', 'mod.common.gameConfig'):
        try:
            _m = __import__(_cm, fromlist=['B_SERVER_MOD'])
            if hasattr(_m, 'B_SERVER_MOD'): return bool(getattr(_m, 'B_SERVER_MOD'))
        except Exception: pass
    return False
def _nemc_add_runtime_path(rp):
    for _nm in ('notify', 'common.notify', 'mod.common.notify'):
        try:
            _m = __import__(_nm, fromlist=['add_mod_runtime_path'])
            _fn = getattr(_m, 'add_mod_runtime_path', None)
            if callable(_fn):
                _fn(rp)
                return
        except Exception: pass
for _mm_name in ('mod.common.minecraftMod', 'common.minecraftMod'):
    try:
        _cmm = __import__(_mm_name, fromlist=['MinecraftMod'])
        _MCMod = getattr(_cmm, 'MinecraftMod', None)
        if _MCMod is not None and not getattr(_MCMod, '_nemc_plain_py_hooked', False):
            _orig_load = getattr(_MCMod, 'load_mod', None)
            if callable(_orig_load):
                def _mk_load(_orig):
                    def _w_load_mod(self, addon_path, mod_main_path_list, mcp_file_path_list, *a, **kw):
                        if (not _nemc_is_windows()) and (not mcp_file_path_list) and mod_main_path_list:
                            if not _nemc_is_server_mod() and callable(getattr(self, 'ResetHideGui', None)):
                                try: self.ResetHideGui()
                                except Exception: pass
                            runtimePath = addon_path.rstrip('/\\') + '/'
                            _nemc_add_runtime_path(runtimePath)
                            if runtimePath not in sys.path: sys.path.insert(0, runtimePath)
                            sys.path_importer_cache.pop(runtimePath, None)
                            sys.path_importer_cache.pop(addon_path, None)
                            _srp = getattr(self, 'serverModRuntimePaths', None)
                            if isinstance(_srp, list) and runtimePath not in _srp: _srp.append(runtimePath)
                            elif isinstance(_srp, set): _srp.add(runtimePath)
                            if callable(getattr(self, 'LoadMoblieAddonPy', None)):
                                return self.LoadMoblieAddonPy(mod_main_path_list, 'InitServer')
                        return _orig(self, addon_path, mod_main_path_list, mcp_file_path_list, *a, **kw)
                    return _w_load_mod
                _MCMod.load_mod = _mk_load(_orig_load)
            _raw_iid = _MCMod.__dict__.get('GetIIDByMcp')
            _orig_iid = getattr(_MCMod, 'GetIIDByMcp', None)
            if callable(_orig_iid):
                def _mk_iid(_orig):
                    def _w_get_iid(*a, **kw):
                        _r = _orig(*a, **kw)
                        if _r: return _r
                        for _x in a:
                            if isinstance(_x, basestring) and _x:
                                _fb = _nemc_iid_from_path(_x)
                                if _fb: return _fb
                        return _r
                    return _w_get_iid
                _w_iid = _mk_iid(_orig_iid)
                if isinstance(_raw_iid, staticmethod): _MCMod.GetIIDByMcp = staticmethod(_w_iid)
                elif isinstance(_raw_iid, classmethod):
                    def _mk_cls(_f):
                        def _w_cls(cls, *a, **kw): return _f(*a, **kw)
                        return _w_cls
                    _MCMod.GetIIDByMcp = classmethod(_mk_cls(_w_iid))
                else: _MCMod.GetIIDByMcp = _w_iid
            _MCMod._nemc_plain_py_hooked = True
    except Exception: pass
for _log_mod_name in ('mcp_mod_log', 'common.mcp_mod_log', 'mod.common.mcp_mod_log'):
    try:
        _lm = __import__(_log_mod_name, fromlist=['DetectMcpName'])
        _orig_det = getattr(_lm, 'DetectMcpName', None)
        if callable(_orig_det) and not getattr(_lm, '_nemc_plain_det_hooked', False):
            def _mk_det(_f):
                def _w_det(*a, **kw):
                    _r = _f(*a, **kw)
                    if _r: return _r
                    for _x in a:
                        if isinstance(_x, basestring) and _x:
                            _fb = _nemc_iid_from_path(_x)
                            if _fb: return _fb
                    return _r
                return _w_det
            _lm.DetectMcpName = _mk_det(_orig_det)
            _lm._nemc_plain_det_hooked = True
    except Exception: pass
try:
    from mod.client.plugin.generalSetting import generalSettingsClientSystem as _gscs_mod
    _cls = getattr(_gscs_mod, 'GeneralSettingsClientSystem', None)
    if _cls is not None and not getattr(_cls, '_nemc_plain_iid_hooked', False):
        _orig_gid = getattr(_cls, '_getItemId', None)
        if callable(_orig_gid):
            def _mk_gid(_f):
                def _w_gid(self, *a, **kw):
                    _r = _f(self, *a, **kw)
                    if _r: return _r
                    for _x in a:
                        _fp = getattr(sys.modules.get(getattr(_x, '__module__', '')), '__file__', '')
                        _fb = _nemc_iid_from_path(_fp or (_x if isinstance(_x, basestring) else ''))
                        if _fb: return _fb
                    return _r
                return _w_gid
            _cls._getItemId = _mk_gid(_orig_gid)
        _cls._nemc_plain_iid_hooked = True
except Exception: pass
sys._nemc_plain_py_patched = True
sys._nemc_plain_py_patch_ver = 4
)py";
}

inline void AppendOfflineModSettingsPy(std::ostream& ofs) {
    ofs << R"py(try:
    from mod.client.plugin.generalSetting import generalSettingsClientSystem as _gscs_mod
    _GS = _gscs_mod.GeneralSettingsClientSystem
    if not getattr(_GS, '_nemc_offline_gs_patched', False):
        _orig_gs_init = _GS.__init__
        def _nemc_gs_init(self, namespace, systemName):
            _orig_gs_init(self, namespace, systemName)
            if getattr(self, '_hasCocos', False):
                import mod.client.extraClientApi as _capi
                self._hasCocos = False
                self._RegisterProxy()
                self.ListenForEvent(_capi.GetEngineNamespace(), _capi.GetEngineSystemName(),
                                    'UiInitFinished', self, self._RegisterUI)
        _GS.__init__ = _nemc_gs_init
        _GS._nemc_offline_gs_patched = True
    from mod.client.plugin.generalSetting import SettingInst as _si_mod
    _SI = _si_mod.SettingInst
    if not getattr(_SI, '_nemc_offline_notify_patched', False):
        _orig_notify = _SI._notifyUIRefresh
        def _nemc_notify(self, key, value):
            _sys = getattr(self, '_clientSystem', None)
            if _sys is not None and not getattr(_sys, '_hasCocos', True):
                _cb = getattr(self, '_dropDownOptionUpdateCallback', None)
                if callable(_cb):
                    try: _cb(key, value)
                    except Exception: pass
                return
            return _orig_notify(self, key, value)
        _SI._notifyUIRefresh = _nemc_notify
        _SI._nemc_offline_notify_patched = True
except Exception: pass
for _pm_name in ('mod.client.appmgr.pauseScreenMgr', 'client.appmgr.pauseScreenMgr'):
    try:
        _pm = __import__(_pm_name, fromlist=['PauseScreenMgr'])
        _PSM = getattr(_pm, 'PauseScreenMgr', None)
        if _PSM is not None and not getattr(_PSM, '_nemc_offline_pause_patched', False):
            _orig_create_ps = getattr(_PSM, '_createPauseScreenNode', None)
            if callable(_orig_create_ps):
                def _mk_ps(_orig):
                    def _nemc_create_ps(self, *a, **kw):
                        _r = _orig(self, *a, **kw)
                        try:
                            _nd = getattr(self, 'mNode', None)
                            if _nd is not None:
                                for _attr in ('mComponentBtnPath', 'mComponentBtnPaddingPath'):
                                    _cp = getattr(self, _attr, None)
                                    if _cp:
                                        _ctrl = _nd.GetBaseUIControl(_cp)
                                        if _ctrl is not None: _ctrl.SetVisible(False)
                        except Exception: pass
                        return _r
                    return _nemc_create_ps
                _PSM._createPauseScreenNode = _mk_ps(_orig_create_ps)
            _PSM._nemc_offline_pause_patched = True
    except Exception: pass
)py";
}

inline void AppendSafaiaTargetHintPy(std::ostream& ofs,
                                     std::string_view safaia_host,
                                     std::uint16_t safaia_port) {
    if (safaia_host.empty() || safaia_port == 0U) return;
    ofs << "try:\n"
        << "    from safaia.editor_safaia_client.mcs_safaia import MCSSafaia\n"
        << "    _sf_ip, _sf_port = '" << PyEscapeSingle(safaia_host) << "', " << safaia_port << "\n"
        << "    _inst = MCSSafaia()\n"
        << "    if _inst is not None:\n"
        << "        _inst.ip = _sf_ip\n"
        << "        _inst.port = _sf_port\n"
        << "        _inst.server_accept_flag = True\n"
        << "        if getattr(_inst, 'stage', 0) < 3:\n"
        << "            if getattr(_inst, 'stage', 0) == 2 and getattr(_inst, 'tcp_client', None) is None:\n"
        << "                _inst.stage = 1\n"
        << "            if getattr(_inst, 'tcp_client', None) is None and callable(getattr(_inst, 'connect', None)):\n"
        << "                try: _inst.connect()\n"
        << "                except Exception: pass\n"
        << "except Exception: pass\n";
}

inline std::filesystem::path StagePlainPyLoaderScript(const RuntimePaths& paths,
                                                      bool enable_plain_py_loader,
                                                      std::string_view safaia_host = {},
                                                      std::uint16_t safaia_port = 0,
                                                      bool offline_mod_settings = false) {
    if (!enable_plain_py_loader && !offline_mod_settings && (safaia_host.empty() || safaia_port == 0U)) return {};
    return WriteStagedScript(paths, "nemc_plain_py_loader.py", [&](std::ostream& ofs) {
        if (enable_plain_py_loader) AppendPlainPyLoaderPy(ofs);
        if (offline_mod_settings) AppendOfflineModSettingsPy(ofs);
        AppendSafaiaTargetHintPy(ofs, safaia_host, safaia_port);
    });
}

} // namespace nemc::runtime::detail
