// SPDX-License-Identifier: Apache-2.0
// Private L4 helper staging Python 2.7 scripts for local world creation, existing save re-entry,
// and exact resource/behavior pack attachment via world.play_world.
#pragma once

#include "nemc/common/launch_mode.hpp"
#include "nemc/common/runtime_paths.hpp"
#include "nemc/common/world_config.hpp"
#include "runtime/scripts/launcher_ui_scripts.hpp"

#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <ostream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace nemc::runtime::detail {

inline std::string SanitizeWorldId(std::string_view name) {
    std::string id;
    id.reserve(name.size() + 8);
    for (const char c : name) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (std::isalnum(uc) || c == '_' || c == '-') id.push_back(c);
        else if (c == ' ') id.push_back('_');
    }
    if (id.empty()) id = "nemc_dev_world";
    return id;
}

inline std::string PyEscapeSingle(std::string_view in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (const char c : in) {
        const unsigned char uc = static_cast<unsigned char>(c);
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '\'': out += "\\'"; break;
            case '"':  out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (uc < 0x20U || uc >= 0x7FU) {
                    char buf[8]{};
                    std::snprintf(buf, sizeof(buf), "\\x%02x", static_cast<unsigned int>(uc));
                    out += buf;
                } else {
                    out.push_back(c);
                }
                break;
        }
    }
    return out;
}

inline const char* PyBoolLit(bool v) noexcept { return v ? "True" : "False"; }

inline std::string FormatCheatInfoPyDict(const WorldCheatInfo& ci) {
    std::string out = "{";
    out += "'enable': "; out += PyBoolLit(ci.enable);
    out += ", 'keep_inventory': "; out += PyBoolLit(ci.keep_inventory);
    out += ", 'daylight_cycle': "; out += PyBoolLit(ci.daylight_cycle);
    out += ", 'weather_cycle': "; out += PyBoolLit(ci.weather_cycle);
    out += ", 'mob_spawn': "; out += PyBoolLit(ci.mob_spawn);
    auto append_opt_bool = [&](const char* k, const std::optional<bool>& v) {
        if (!v.has_value()) return;
        out += ", '"; out += k; out += "': "; out += PyBoolLit(*v);
    };
    append_opt_bool("mob_loot", ci.mob_loot);
    append_opt_bool("tile_drops", ci.tile_drops);
    append_opt_bool("entities_drop_loot", ci.entities_drop_loot);
    append_opt_bool("always_day", ci.always_day);
    append_opt_bool("command_blocks_enabled", ci.command_blocks_enabled);
    if (ci.random_tick_speed.has_value()) {
        out += ", 'random_tick_speed': " + std::to_string(*ci.random_tick_speed);
    }
    out.push_back('}');
    return out;
}

inline std::string FormatOptionInfoPyDict(const WorldOptionInfo& oi) {
    std::string out = "{";
    bool first = true;
    for (const auto& [k, v] : oi.bools) {
        if (!first) out += ", ";
        first = false;
        out += "'"; out += PyEscapeSingle(k); out += "': "; out += PyBoolLit(v);
    }
    for (const auto& [k, v] : oi.ints) {
        if (!first) out += ", ";
        first = false;
        out += "'"; out += PyEscapeSingle(k); out += "': " + std::to_string(v);
    }
    out.push_back('}');
    return out;
}

inline std::string FormatPyStrList(const std::vector<std::string>& items) {
    std::string out = "[";
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0) out += ", ";
        out.push_back('\'');
        out += PyEscapeSingle(items[i]);
        out.push_back('\'');
    }
    out.push_back(']');
    return out;
}

inline std::string FormatPyOptionalStrList(const std::vector<std::string>& items) {
    return items.empty() ? std::string("None") : FormatPyStrList(items);
}

template <typename WriteFn>
inline std::filesystem::path WriteStagedScript(const RuntimePaths& paths,
                                               std::string_view filename,
                                               WriteFn&& write_fn) {
    const std::filesystem::path script_path = paths.internal_dir / filename;
    std::error_code ec;
    std::filesystem::create_directories(paths.internal_dir, ec);
    std::ofstream ofs(script_path, std::ios::binary | std::ios::trunc);
    if (!ofs) return {};
    write_fn(ofs);
    return script_path;
}

inline std::filesystem::path StageDismissLauncherUpdateUiScript(const RuntimePaths& paths) {
    return WriteStagedScript(paths, "nemc_dismiss_update_ui.py", [](std::ostream& ofs) {
        ofs << "log = []\n";
        AppendDismissLauncherUpdateUiPy(ofs);
    });
}

inline std::filesystem::path StageEnterWorldScript(
    std::string_view world_name,
    WorldType world_type,
    const RuntimePaths& paths,
    bool hide_launcher_update_ui = true,
    bool offline_cocos_gui = false,
    std::string_view world_id = {},
    const std::vector<std::string>& resource_pack_names = {},
    const std::vector<std::string>& behavior_pack_names = {},
    bool hide_dev_watermark = false,
    const WorldCreationConfig& world_config = {}) {
    const std::string display =
        (world_config.basic_info.level_name.has_value() && !world_config.basic_info.level_name->empty())
            ? *world_config.basic_info.level_name
            : (!world_name.empty()
                   ? std::string(world_name)
                   : (!world_id.empty() ? std::string(world_id) : std::string("NEMC_Dev_World")));
    const std::string fallback_id = SanitizeWorldId(!world_id.empty() ? world_id : std::string_view(display));
    const bool is_flat = (world_type == WorldType::Flat);
    const std::string cheat_dict = FormatCheatInfoPyDict(world_config.cheat_info);
    const std::string option_dict = FormatOptionInfoPyDict(world_config.option_info);

    return WriteStagedScript(paths, "nemc_enter_world.py", [&](std::ostream& ofs) {
        ofs << "import inspect, json, os, traceback\nlog = []\n"
            << "wname = '" << PyEscapeSingle(display) << "'\n"
            << "target_wid = '" << PyEscapeSingle(world_id) << "'\n"
            << "fallback_wid = '" << PyEscapeSingle(fallback_id) << "'\n"
            << "wtype_name = '" << WorldTypeName(world_type) << "'\n"
            << "is_flat = " << PyBoolLit(is_flat) << "\n"
            << "w_seed = '" << PyEscapeSingle(world_config.seed) << "'\n"
            << "w_game_type = " << world_config.basic_info.game_type << "\n"
            << "w_bonus_chest = " << PyBoolLit(world_config.bonus_chest) << "\n"
            << "w_start_map = " << PyBoolLit(world_config.start_with_map) << "\n"
            << "w_cheat_enable = " << PyBoolLit(world_config.cheat_info.enable) << "\n"
            << "rp_names = " << FormatPyOptionalStrList(resource_pack_names) << "\n"
            << "bp_names = " << FormatPyOptionalStrList(behavior_pack_names) << "\n"
            << "cand_world_dirs = ['" << kGuestSharingDir << "/minecraftWorlds', '"
            << kGuestExternalDir << "/games/com.netease/minecraftWorlds', '"
            << kGuestInternalDir << "/sharing/minecraftWorlds', '"
            << kGuestInternalDir << "/games/com.netease/minecraftWorlds']\n"
            << "cand_pack_roots = ['" << kGuestInternalDir << "/games/com.netease', '"
            << kGuestExternalDir << "/games/com.netease', '"
            << kGuestSharingDir << "/games/com.netease']\n"
            << R"py(_enter_state = {'done': False}
def _call_create(fn, lid):
    gen_val = 2 if is_flat else 1
    try:
        spec = inspect.getargspec(fn)
        defaults = spec.defaults or ()
        req = len(spec.args) - len(defaults)
        vals = []
        for idx, nm in enumerate(spec.args):
            ln = nm.lower()
            if idx == 0 or 'level' in ln or 'lid' in ln or ln == 'id': vals.append(lid)
            elif 'flat' in ln: vals.append(is_flat)
            elif 'world_type' in ln or 'generator' in ln or 'gen_type' in ln: vals.append(gen_val)
            elif 'seed' in ln: vals.append(w_seed)
            elif 'game_type' in ln or 'game_mode' in ln or 'mode' in ln: vals.append(w_game_type)
            elif 'bonus' in ln: vals.append(w_bonus_chest)
            elif 'map' in ln: vals.append(w_start_map)
            elif 'cheat' in ln: vals.append(w_cheat_enable)
            elif 'multi' in ln: vals.append(False)
            elif idx >= req: vals.append(defaults[idx - req])
            else: vals.append(0)
        return fn(*vals)
    except TypeError:
        return fn(lid, gen_val, w_bonus_chest, w_start_map, w_seed, w_game_type)
def _call_play(fn, lid, name, pinfo, rp_names=rp_names, bp_names=bp_names):
    base = [lid, name, rp_names, bp_names, pinfo, None, {'multiplayer_game_type': )py"
            << world_config.multiplayer_game_type
            << R"py(}, None]
    try:
        nargs = len(inspect.getargspec(fn).args)
    except TypeError:
        nargs = len(base)
    try:
        return fn(*base[:nargs])
    except TypeError:
        fb = list(base)
        if fb[2] is None: fb[2] = []
        if fb[3] is None: fb[3] = []
        return fn(*fb[:nargs])
def _read_json_file(path):
    try:
        with open(path, 'rb') as jf:
            return json.loads(jf.read().decode('utf-8-sig', 'ignore'))
    except Exception:
        return None
def _resolve_saved_packs(world_dir, json_name, pack_subdir, pack_roots=None):
    if not world_dir: return None
    data = _read_json_file(os.path.join(world_dir, json_name))
    if (not isinstance(data, list) or not data) and json_name.startswith('netease_'):
        data = _read_json_file(os.path.join(world_dir, json_name[len('netease_'):]))
    if not isinstance(data, list) or not data: return None
    want_ids = []
    for item in data:
        if isinstance(item, dict):
            pid = item.get('pack_id')
            if pid:
                try: pid_l = pid.strip().lower()
                except Exception: pid_l = ''
                if pid_l: want_ids.append(pid_l)
    if not want_ids: return None
    roots = list(pack_roots) if pack_roots is not None else list(cand_pack_roots)
    w_base = os.path.dirname(os.path.dirname(world_dir))
    if w_base and w_base not in roots: roots.insert(0, w_base)
    subdirs = [pack_subdir]
    if not pack_subdir.startswith('development_'):
        subdirs.append('development_' + pack_subdir)
    uuid_to_dir = {}
    for root in roots:
        for sub in subdirs:
            pdir = os.path.join(root, sub)
            if not os.path.isdir(pdir): continue
            try: entries = sorted(os.listdir(pdir))
            except Exception: continue
            for entry in entries:
                mf = _read_json_file(os.path.join(pdir, entry, 'manifest.json'))
                if not isinstance(mf, dict): continue
                hdr = mf.get('header')
                uid = hdr.get('uuid') if isinstance(hdr, dict) else None
                if uid:
                    try: uid_l = uid.strip().lower()
                    except Exception: uid_l = ''
                    if uid_l and uid_l not in uuid_to_dir: uuid_to_dir[uid_l] = entry
    resolved = []
    for pid in want_ids:
        folder = uuid_to_dir.get(pid)
        if folder and folder not in resolved: resolved.append(folder)
    return resolved if resolved else None
def _find_existing_world(target):
    if not target: return None, None, None
    cand_dirs = list(cand_world_dirs)
    try:
        import world
        wp = world.get_worlds_path() if hasattr(world, 'get_worlds_path') else None
        if wp and wp not in cand_dirs: cand_dirs.insert(0, wp)
    except Exception: pass
    for base in cand_dirs:
        if not base or not os.path.isdir(base): continue
        try: entries = sorted(os.listdir(base))
        except Exception: continue
        for entry in entries:
            wdir = os.path.join(base, entry)
            if not os.path.isdir(wdir) or not os.path.isfile(os.path.join(wdir, 'level.dat')): continue
            lvl_name = ''
            ln_path = os.path.join(wdir, 'levelname.txt')
            if os.path.isfile(ln_path):
                try:
                    with open(ln_path, 'rb') as lf: lvl_name = lf.read().lstrip('\xef\xbb\xbf').strip()
                except Exception: pass
            if entry == target or (fallback_wid and entry == fallback_wid) or (lvl_name and lvl_name == target):
                return entry, (lvl_name or wname or entry), wdir
    return None, None, None
def _nemc_notify_safaia_play_world(lid):
    try:
        from safaia.editor_safaia_client.mcs_safaia import MCSSafaia
        _sf = MCSSafaia()
        if _sf is not None and getattr(_sf, 'stage', 0) >= 3 and callable(getattr(_sf, 'on_play_world', None)):
            try: _sf.on_play_world()
            except TypeError: _sf.on_play_world(lid)
            log.append('safaia_on_play_world=True')
    except Exception: pass
def _nemc_enter_world():
    if _enter_state['done']: return
    _enter_state['done'] = True
    try:
        import _rnmodule
        if hasattr(_rnmodule, 'closeRN'): _rnmodule.closeRN()
    except Exception: pass
    try:
        import world
        player_info = {'user_name': ')py"
            << PyEscapeSingle(world_config.player_info.user_name)
            << "', 'user_id': '"
            << PyEscapeSingle(world_config.player_info.user_id)
            << R"py('}
        matched_id, matched_name, matched_dir = _find_existing_world(target_wid)
        if matched_id:
            eff_rp = rp_names if rp_names is not None else _resolve_saved_packs(matched_dir, 'netease_world_resource_packs.json', 'resource_packs')
            eff_bp = bp_names if bp_names is not None else _resolve_saved_packs(matched_dir, 'netease_world_behavior_packs.json', 'behavior_packs')
            if '_nemc_q2_enter_battle' in globals(): _nemc_q2_enter_battle(matched_id, matched_name or wname)
            _nemc_notify_safaia_play_world(matched_id)
            can_play = world.can_play_world(matched_id) if hasattr(world, 'can_play_world') else -1
            played = _call_play(world.play_world, matched_id, matched_name or wname, player_info, eff_rp, eff_bp)
            log.append('reenter=True lid=' + str(matched_id) + ' can_play=' + repr(can_play) + ' play=' + repr(played))
        else:
            lid = fallback_wid if target_wid else (world.new_level_id() if hasattr(world, 'new_level_id') else fallback_wid)
            created = _call_create(world.create_world, lid)
            if created and hasattr(world, 'set_world_info'):
                try:
                    world.set_world_info(lid, {
                        'basic_info': {'game_type': )py"
            << world_config.basic_info.game_type
            << ", 'difficulty': " << world_config.basic_info.difficulty
            << ", 'level_name': wname, 'player_permission_level': "
            << world_config.basic_info.player_permission_level
            << "},\n"
            << "                        'option_info': " << option_dict << ",\n"
            << "                        'cheat_info': " << cheat_dict << ",\n"
            << R"py(                    })
                except Exception: pass
            if '_nemc_q2_enter_battle' in globals(): _nemc_q2_enter_battle(lid, wname)
            _nemc_notify_safaia_play_world(lid)
            can_play = world.can_play_world(lid) if hasattr(world, 'can_play_world') else -1
            played = _call_play(world.play_world, lid, wname, player_info)
            log.append('wtype=' + wtype_name + ' lid=' + str(lid) + ' create=' + repr(created) + ' can_play=' + repr(can_play) + ' play=' + repr(played))
    except Exception:
        log.append('world_exc=' + traceback.format_exc())
    try:
        if 'OUT_PATH' in globals() and OUT_PATH:
            with open(OUT_PATH, 'wb') as f: f.write('\n'.join(log) + '\n')
    except Exception: pass
)py";
        if (hide_launcher_update_ui) {
            AppendDismissLauncherUpdateUiPy(ofs);
        } else {
            ofs << "try:\n    import MUI\n    if hasattr(MUI, 'EnableRenderLoadingScreen'): MUI.EnableRenderLoadingScreen(False)\nexcept Exception:\n    pass\n";
        }
        if (offline_cocos_gui) {
            AppendOfflineCocosGuiBootstrapPy(ofs, hide_dev_watermark);
            ofs << R"py(try:
    import MUI, launcher.launcher as _ll
    _ready_now = (hasattr(MUI, 'QueryCocosReady') and MUI.QueryCocosReady()) or getattr(_ll, 'has_init', False)
    if _ready_now or not hasattr(_ll, 'start_login_progress'):
        _nemc_q2_bootstrap()
        _nemc_enter_world()
    elif not getattr(_ll, '_nemc_q2_start_wrapped', False):
        def _make_q2_start(_prev):
            def _nemc_q2_start(*a, **kw):
                _r = _prev(*a, **kw)
                _nemc_q2_bootstrap()
                _nemc_enter_world()
                return _r
            return _nemc_q2_start
        _ll.start_login_progress = _make_q2_start(_ll.start_login_progress)
        _ll._nemc_q2_start_wrapped = True
except Exception:
    log.append('q2_hook_exc=' + traceback.format_exc())
    _nemc_enter_world()
)py";
        } else {
            ofs << "_nemc_enter_world()\n";
        }
    });
}

} // namespace nemc::runtime::detail
