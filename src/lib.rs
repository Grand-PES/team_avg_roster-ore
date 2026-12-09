//! Standalone C ABI example plugin for Ore (`OreHostApi` v2):
//!
//! Replaces PES2021's Starting-XI `team_avg` evaluation with above-Q1
//! full-roster averages (`[overall, att, mid, def]`, with GK counted toward
//! DEF) using **only** the mod-agnostic [`OreHostApi`] v2 primitives:
//!
//! - `pattern_scan_exec` / `pattern_scan_range` / `read_rel32_target`
//! - `hook_install_into` / `hook_remove`
//! - `bp_get` (queries `sider-bp` without exposing `bp` to Lua)
//! - `readable_len` span validation + `debug_flags`
//!
//! `ore.dll` has zero knowledge of `team_avg` internals or this plugin's debug bit.

pub mod roster;

use std::ffi::c_void;
use std::sync::Mutex;
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use ore_plugin_abi::{ORE_PLUGIN_ABI_VERSION, OreHostApi, sdk::HostRef};

use crate::roster::{BP_DB_OFFSET, MemReader, RosterAvg, compute_roster_avg};

/// Plugin-defined `debug` bitmask flag (matches `debug = 4096` in `ore.ini`).
/// Defined strictly by this plugin, never inside `ore-plugin-abi`.
const PLUGIN_DEBUG_FLAG: i64 = 4096;

/// One-time contiguous span cap around `db_root` (~32 MiB covers player + team tables).
const DB_SPAN_PROBE_BYTES: usize = 0x0200_0000;

/// Minimum readable span required by PES2021's OVR evaluator for one player record.
const PLAYER_REC_LEN: usize = 0x17C;

// Verified PES2021 x86_64 prologue patterns (`pick0` @ `0x14151ec30`, `pickn` @ `0x141519330`).
const PAT_PICK0: &[u8] = &[
    0x40, 0x53, 0x55, 0x56, 0x48, 0x81, 0xec, 0xc0, 0x01, 0x00, 0x00, 0x48, 0x8b, 0x05, 0x00, 0x00,
    0x00, 0x00, 0x48, 0x33, 0xc4, 0x48, 0x89, 0x84, 0x24, 0x70, 0x01, 0x00, 0x00, 0x8b, 0x05, 0x00,
    0x00, 0x00, 0x00, 0x48, 0x8b, 0xd9, 0x49, 0x8b, 0xe8, 0x48, 0x8b, 0xf2, 0x44, 0x8b, 0x01, 0x41,
    0x8b, 0xc8, 0x33, 0xc8, 0xf7, 0xc1, 0xff, 0x3f, 0x00, 0x00, 0x75, 0x13, 0x44, 0x33, 0xc0, 0x41,
    0xf7, 0xc0, 0x00, 0xc0, 0xff, 0xff, 0x75, 0x07, 0xb0, 0x46,
];
const MASK_PICK0: &[u8] =
    b"xxxxxxxxxxxxxx????xxxxxxxxxxxxx????xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
// Verify: offsets 14..18 (cookie rel32) and 31..35 (sentinel sig rel32) are wildcarded.
const _: () = {
    assert!(PAT_PICK0.len() == 74);
    assert!(MASK_PICK0.len() == PAT_PICK0.len());
    let mut i = 0;
    while i < PAT_PICK0.len() {
        let is_wild = (i >= 14 && i < 18) || (i >= 31 && i < 35);
        assert!(MASK_PICK0[i] == if is_wild { b'?' } else { b'x' });
        i += 1;
    }
};

const PAT_PICKN: &[u8] = &[
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x44, 0x8b, 0x09, 0x8b, 0xfa, 0x8b,
    0x05, 0x00, 0x00, 0x00, 0x00, 0x45, 0x8b, 0xc1, 0x44, 0x33, 0xc0, 0x48, 0x8b, 0xd9, 0x41, 0xf7,
    0xc0, 0xff, 0x3f, 0x00, 0x00, 0x75, 0x19, 0x44, 0x33, 0xc8, 0x41, 0xf7, 0xc1, 0x00, 0xc0, 0xff,
    0xff, 0x75, 0x0d, 0xb0, 0x32,
];
const MASK_PICKN: &[u8] = b"xxxxxxxxxxxxxxxxx????xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
const _: () = {
    assert!(PAT_PICKN.len() == 53);
    assert!(MASK_PICKN.len() == PAT_PICKN.len());
    let mut i = 0;
    while i < PAT_PICKN.len() {
        let is_wild = i >= 17 && i < 21;
        assert!(MASK_PICKN[i] == if is_wild { b'?' } else { b'x' });
        i += 1;
    }
};

const PICKN_TAIL_EPILOGUE: &[u8] = &[
    0x48, 0x8b, 0x5c, 0x24, 0x30, 0x48, 0x83, 0xc4, 0x20, 0x5f, 0xe9,
];
const OVR_CALL_PAT: &[u8] = &[
    0xc7, 0x44, 0x24, 0x20, 0x0d, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x54, 0x24, 0x20, 0x48, 0x8b, 0xcf,
    0xe8,
];

static HOST: AtomicPtr<OreHostApi> = AtomicPtr::new(std::ptr::null_mut());
static HOOK_PICK0: AtomicU64 = AtomicU64::new(0);
static HOOK_PICKN: AtomicU64 = AtomicU64::new(0);
static ORIG_PICK0: AtomicU64 = AtomicU64::new(0);
static ORIG_PICKN: AtomicU64 = AtomicU64::new(0);
static FN_PLAYER_OVR: AtomicU64 = AtomicU64::new(0);

static LAST_RESULT: Mutex<Option<(u64, u32, RosterAvg)>> = Mutex::new(None);

fn clear_runtime_state() {
    HOOK_PICK0.store(0, Ordering::Release);
    HOOK_PICKN.store(0, Ordering::Release);
    ORIG_PICK0.store(0, Ordering::Release);
    ORIG_PICKN.store(0, Ordering::Release);
    FN_PLAYER_OVR.store(0, Ordering::Release);
    if let Ok(mut g) = LAST_RESULT.lock() {
        *g = None;
    }
}

fn current_host<'a>() -> Option<HostRef<'a>> {
    let ptr = HOST.load(Ordering::Acquire) as *const OreHostApi;
    // SAFETY: `HOST` only stores pointers validated in `ore_plugin_init` (and
    // valid for the host's process lifetime) until cleared in `ore_plugin_shutdown`.
    unsafe { HostRef::from_raw(ptr) }
}

/// Fast span-cached DB memory reader + game OVR evaluator.
///
/// Validates `[db_root, db_root + span_len)` once via `host.readable_len` per
/// roster calculation so binary searches read committed in-process DB pages
/// without issuing hundreds of `VirtualQuery` syscalls per team.
struct HostMem<'a> {
    host: HostRef<'a>,
    span_start: u64,
    span_end: u64,
    fn_ovr: u64,
}

impl<'a> HostMem<'a> {
    fn new(host: HostRef<'a>, db_root: u64, fn_ovr: u64) -> Self {
        let span_len = if db_root != 0 {
            host.readable_len(db_root, DB_SPAN_PROBE_BYTES)
        } else {
            0
        };
        Self {
            host,
            span_start: db_root,
            span_end: db_root.saturating_add(span_len as u64),
            fn_ovr,
        }
    }

    fn span_covers(&self, addr: u64, len: usize) -> bool {
        let Some(end) = addr.checked_add(len as u64) else {
            return false;
        };
        addr != 0 && addr >= self.span_start && end <= self.span_end
    }
}

impl MemReader for HostMem<'_> {
    fn read_bytes(&self, addr: u64, dst: &mut [u8]) -> bool {
        if addr == 0 || dst.is_empty() {
            return false;
        }
        if self.span_covers(addr, dst.len()) {
            // SAFETY: `addr..addr + dst.len()` lies inside `[span_start, span_end)`
            // validated committed readable for this synchronous call.
            unsafe {
                std::ptr::copy_nonoverlapping(addr as *const u8, dst.as_mut_ptr(), dst.len());
            }
            return true;
        }
        self.host.read_bytes(addr, dst)
    }

    fn player_ovr(&self, player_rec: u64) -> Option<u8> {
        if player_rec == 0 || self.fn_ovr == 0 {
            return None;
        }
        if !self.span_covers(player_rec, PLAYER_REC_LEN)
            && self.host.readable_len(player_rec, PLAYER_REC_LEN) < PLAYER_REC_LEN
        {
            return None;
        }
        type FnPlayerOvr = unsafe extern "system" fn(*const c_void, *const u32, u32) -> u8;
        // SAFETY: `fn_ovr` was resolved and verified readable at plugin init.
        let eval: FnPlayerOvr = unsafe { std::mem::transmute(self.fn_ovr as usize) };
        let mode_tag = 0x0Du32;
        // SAFETY: `player_rec` is readable for `PLAYER_REC_LEN` bytes and `mode_tag` is on stack.
        let ovr = unsafe { eval(player_rec as *const c_void, &mode_tag, 2) };
        (1..=99).contains(&ovr).then_some(ovr)
    }
}

/// Follow `fn_pickn` -> epilogue `jmp rel32` (`pickn_tail`) -> `fn_player_ovr`.
fn resolve_player_ovr_fn(host: HostRef<'_>, fn_pickn: u64) -> Option<u64> {
    let hit1 = host.pattern_scan_range(fn_pickn, 0x70, PICKN_TAIL_EPILOGUE, None)?;
    let tail = host.read_rel32_target(hit1 + PICKN_TAIL_EPILOGUE.len() as u64)?;
    let hit2 = host.pattern_scan_range(tail, 0x160, OVR_CALL_PAT, None)?;
    let fn_ovr = host.read_rel32_target(hit2 + OVR_CALL_PAT.len() as u64)?;
    (fn_ovr != 0 && host.readable_len(fn_ovr, 1) >= 1).then_some(fn_ovr)
}

fn eval_or_cached(host: HostRef<'_>, sig: u32) -> Option<RosterAvg> {
    let db_root = host.bp_get(BP_DB_OFFSET);
    if db_root == 0 {
        return None;
    }
    if let Ok(guard) = LAST_RESULT.lock()
        && let Some((cached_db, cached_sig, res)) = *guard
        && cached_db == db_root
        && cached_sig == sig
    {
        return Some(res);
    }

    let fn_ovr = FN_PLAYER_OVR.load(Ordering::Acquire);
    let mem = HostMem::new(host, db_root, fn_ovr);
    match compute_roster_avg(&mem, db_root, sig) {
        Ok(res) => {
            if let Ok(mut guard) = LAST_RESULT.lock() {
                *guard = Some((db_root, sig, res));
            }
            if host.debug_enabled(PLUGIN_DEBUG_FLAG) {
                let q1_str = if res.q1_x2.is_multiple_of(2) {
                    format!("{}", res.q1_x2 / 2)
                } else {
                    format!("{}.5", res.q1_x2 / 2)
                };
                host.log_info(&format!(
                    "team_avg_roster: sig={sig:#010x} db={db_root:#x} career={} squad={} resolved={} q1={q1_str} kept={} (att={},mid={},def+gk={}) -> {:?}",
                    res.career_mode,
                    res.squad_count,
                    res.resolved_count,
                    res.kept_count,
                    res.att_count,
                    res.mid_count,
                    res.def_count,
                    res.indices
                ));
            }
            Some(res)
        }
        Err(fb) => {
            if host.debug_enabled(PLUGIN_DEBUG_FLAG) {
                host.log_info(&format!(
                    "team_avg_roster: sig={sig:#010x} db={db_root:#x} fallback({}) career={} teams={} recs={} squad={}",
                    fb.reason, fb.career_mode, fb.team_count, fb.player_rec_count, fb.squad_count
                ));
            }
            None
        }
    }
}

unsafe extern "system" fn detour_pick0(sig_ptr: *const u32, p1: *const u32, p2: *const u32) -> u8 {
    let orig = ORIG_PICK0.load(Ordering::Acquire);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if sig_ptr.is_null() || p1.is_null() {
            return None;
        }
        // SAFETY: callers of `pick0` pass valid stack/register pointers for `(sig, &mode)`.
        let mode = unsafe { *p1 };
        if mode != 6 {
            return None;
        }
        // SAFETY: `sig_ptr` points to a readable `u32` team signature.
        let sig = unsafe { *sig_ptr };
        let host = current_host()?;
        eval_or_cached(host, sig).map(|r| r.indices[0])
    }));
    if let Ok(Some(ov)) = res {
        return ov;
    }
    if orig == 0 {
        return 0;
    }
    type FnPick0 = unsafe extern "system" fn(*const u32, *const u32, *const u32) -> u8;
    // SAFETY: `orig` holds the host-generated relocated original `fn_pick0` trampoline.
    let f: FnPick0 = unsafe { std::mem::transmute(orig as usize) };
    // SAFETY: forwarding identical arguments into the original `fn_pick0` prologue.
    unsafe { f(sig_ptr, p1, p2) }
}

unsafe extern "system" fn detour_pickn(sig_ptr: *const u32, selector: u32) -> u8 {
    let orig = ORIG_PICKN.load(Ordering::Acquire);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if sig_ptr.is_null() || selector > 2 {
            return None;
        }
        // SAFETY: `sig_ptr` points to a readable `u32` team signature.
        let sig = unsafe { *sig_ptr };
        let host = current_host()?;
        let avg = eval_or_cached(host, sig)?;
        Some(match selector {
            2 => avg.indices[1], // ATT
            1 => avg.indices[2], // MID
            0 => avg.indices[3], // DEF (+ GK)
            _ => return None,
        })
    }));
    if let Ok(Some(ov)) = res {
        return ov;
    }
    if orig == 0 {
        return 0;
    }
    type FnPickN = unsafe extern "system" fn(*const u32, u32) -> u8;
    // SAFETY: `orig` holds the host-generated relocated original `fn_pickn` trampoline.
    let f: FnPickN = unsafe { std::mem::transmute(orig as usize) };
    // SAFETY: forwarding identical arguments into the original `fn_pickn` prologue.
    unsafe { f(sig_ptr, selector) }
}

/// Plugin ABI version handshake.
#[unsafe(no_mangle)]
pub extern "C" fn ore_plugin_abi_version() -> u32 {
    ORE_PLUGIN_ABI_VERSION
}

/// Initialize the plugin via global `OreHostApi` v2 pattern scan + inline hooks.
///
/// # Safety
/// `host` must be null or point to a valid [`OreHostApi`] table living for the
/// plugin's loaded lifetime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ore_plugin_init(host: *const OreHostApi) -> u8 {
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: caller upholds `host` pointer validity for the plugin lifetime.
        let Some(host_ref) = (unsafe { HostRef::from_raw(host) }) else {
            return 0;
        };
        clear_runtime_state();

        let Some(fn_pick0) = host_ref.pattern_scan_exec(PAT_PICK0, Some(MASK_PICK0)) else {
            host_ref.log_warn("team_avg_roster: fn_pick0 pattern not found; plugin inactive");
            return 0;
        };
        let Some(fn_pickn) = host_ref.pattern_scan_exec(PAT_PICKN, Some(MASK_PICKN)) else {
            host_ref.log_warn("team_avg_roster: fn_pickn pattern not found; plugin inactive");
            return 0;
        };
        let Some(fn_ovr) = resolve_player_ovr_fn(host_ref, fn_pickn) else {
            host_ref.log_warn("team_avg_roster: fn_player_ovr target not found; plugin inactive");
            return 0;
        };

        HOST.store(host as *mut OreHostApi, Ordering::Release);
        FN_PLAYER_OVR.store(fn_ovr, Ordering::Release);

        // SAFETY: `detour_pick0` matches PES2021 `fn_pick0`'s Win64 ABI and
        // `ORIG_PICK0` is populated before `fn_pick0` is armed.
        let Some(h0) = (unsafe {
            host_ref.hook_install_into(
                fn_pick0,
                detour_pick0 as *const () as u64,
                ORIG_PICK0.as_ptr(),
            )
        }) else {
            HOST.store(std::ptr::null_mut(), Ordering::Release);
            clear_runtime_state();
            host_ref.log_warn("team_avg_roster: failed to hook fn_pick0");
            return 0;
        };
        HOOK_PICK0.store(h0, Ordering::Release);

        // SAFETY: `detour_pickn` matches PES2021 `fn_pickn`'s Win64 ABI and
        // `ORIG_PICKN` is populated before `fn_pickn` is armed.
        let Some(hn) = (unsafe {
            host_ref.hook_install_into(
                fn_pickn,
                detour_pickn as *const () as u64,
                ORIG_PICKN.as_ptr(),
            )
        }) else {
            host_ref.hook_remove(h0);
            HOST.store(std::ptr::null_mut(), Ordering::Release);
            clear_runtime_state();
            host_ref.log_warn("team_avg_roster: failed to hook fn_pickn");
            return 0;
        };
        HOOK_PICKN.store(hn, Ordering::Release);

        host_ref.log_info(
            "team_avg_roster: initialized (above-Q1 roster ATT/MID/DEF+GK; standalone detours)",
        );
        1
    }));
    res.unwrap_or(0)
}

/// Remove inline hooks and clear plugin state.
#[unsafe(no_mangle)]
pub extern "C" fn ore_plugin_shutdown() {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Some(host_ref) = current_host() {
            let hn = HOOK_PICKN.swap(0, Ordering::AcqRel);
            if hn != 0 {
                host_ref.hook_remove(hn);
            }
            let h0 = HOOK_PICK0.swap(0, Ordering::AcqRel);
            if h0 != 0 {
                host_ref.hook_remove(h0);
            }
        }
        HOST.store(std::ptr::null_mut(), Ordering::Release);
        clear_runtime_state();
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const FAKE_OVR_OFF: usize = 0x120;

    thread_local! {
        static TEST_DB_ROOT: RefCell<u64> = const { RefCell::new(0) };
        static TEST_CODE_BASE: RefCell<(u64, usize)> = const { RefCell::new((0, 0)) };
        static TEST_HOOK_INSTALLED: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
        static TEST_LOGS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    unsafe extern "C" fn fake_log(_level: u32, msg: *const u8, len: usize) {
        // SAFETY: test passes valid UTF-8 slice.
        let s = std::str::from_utf8(unsafe { std::slice::from_raw_parts(msg, len) })
            .unwrap_or("")
            .to_string();
        TEST_LOGS.with(|l| l.borrow_mut().push(s));
    }

    unsafe extern "C" fn fake_read(addr: u64, dst: *mut u8, len: usize) -> u8 {
        if addr == 0 || dst.is_null() || len == 0 {
            return 0;
        }
        // SAFETY: test passes valid local DB/code buffer address.
        unsafe { std::ptr::copy_nonoverlapping(addr as *const u8, dst, len) };
        1
    }

    unsafe extern "C" fn fake_write(_addr: u64, _src: *const u8, _len: usize) -> u8 {
        0
    }

    unsafe extern "C" fn fake_readable(addr: u64, max_len: usize) -> usize {
        if addr == 0 { 0 } else { max_len }
    }

    unsafe extern "C" fn fake_pattern_scan(
        pattern: *const u8,
        mask: *const u8,
        len: usize,
        start_addr: u64,
        search_len: usize,
    ) -> u64 {
        let (scan_base, scan_len) = if start_addr != 0 && search_len != 0 {
            (start_addr, search_len)
        } else {
            TEST_CODE_BASE.with(|c| *c.borrow())
        };
        if scan_base == 0 || scan_len < len {
            return 0;
        }
        // SAFETY: test allocates contiguous `scan_base..scan_base+scan_len` and `pattern[..len]`.
        let hay = unsafe { std::slice::from_raw_parts(scan_base as *const u8, scan_len) };
        // SAFETY: valid pattern slice.
        let pat = unsafe { std::slice::from_raw_parts(pattern, len) };
        let msk = if mask.is_null() {
            None
        } else {
            // SAFETY: valid mask slice.
            Some(unsafe { std::slice::from_raw_parts(mask, len) })
        };
        for off in 0..=hay.len() - len {
            let ok = (0..len).all(|i| msk.is_some_and(|m| m[i] == b'?') || hay[off + i] == pat[i]);
            if ok {
                return scan_base + off as u64;
            }
        }
        0
    }

    unsafe extern "C" fn fake_hook_install(
        site: u64,
        _detour_fn: u64,
        out_trampoline: *mut u64,
    ) -> u64 {
        let pick0_base = TEST_CODE_BASE.with(|c| c.borrow().0);
        let tramp = if site == pick0_base {
            orig_pick0_stub as *const () as u64
        } else {
            orig_pickn_stub as *const () as u64
        };
        if !out_trampoline.is_null() {
            // SAFETY: caller passes writable AtomicU64 cell.
            unsafe { *out_trampoline = tramp };
        }
        TEST_HOOK_INSTALLED.with(|h| h.borrow_mut().push(site));
        site
    }

    unsafe extern "C" fn fake_hook_remove(handle: u64) -> u8 {
        TEST_HOOK_INSTALLED.with(|h| h.borrow_mut().retain(|&x| x != handle));
        1
    }

    unsafe extern "C" fn fake_bp_resolve() -> u8 {
        1
    }

    unsafe extern "C" fn fake_bp_base() -> u64 {
        0x1000
    }

    unsafe extern "C" fn fake_bp_get(offset: u32) -> u64 {
        if offset == BP_DB_OFFSET {
            TEST_DB_ROOT.with(|r| *r.borrow())
        } else {
            0
        }
    }

    unsafe extern "C" fn fake_query_extension(
        _name: *const u8,
        _len: usize,
        _out_ptr: *mut *const c_void,
        _out_size: *mut usize,
    ) -> u8 {
        0
    }

    unsafe extern "system" fn orig_pick0_stub(
        _sig: *const u32,
        _mode: *const u32,
        _arg3: *const u32,
    ) -> u8 {
        44
    }

    unsafe extern "system" fn orig_pickn_stub(_sig: *const u32, _selector: u32) -> u8 {
        55
    }

    unsafe extern "system" fn fake_player_ovr(
        player_rec: *const c_void,
        mode_tag: *const u32,
        arg2: u32,
    ) -> u8 {
        if player_rec.is_null() || mode_tag.is_null() {
            return 0;
        }
        // SAFETY: test passes valid stack `mode_tag` and `player_rec + FAKE_OVR_OFF`.
        if unsafe { *mode_tag } != 0x0D || arg2 != 2 {
            return 0;
        }
        // SAFETY: `player_rec` lives inside the test `db` buffer.
        unsafe { *((player_rec as u64 + FAKE_OVR_OFF as u64) as *const u8) }
    }

    #[test]
    fn standalone_plugin_scans_hooks_overrides_and_falls_back_cleanly() {
        assert_eq!(ore_plugin_abi_version(), ORE_PLUGIN_ABI_VERSION);

        // Build synthetic executable image region:
        //   0x000..0x060 = PAT_PICK0
        //   0x080..0x100 = PAT_PICKN + PICKN_TAIL_EPILOGUE (rel32 -> 0x180)
        //   0x180..0x240 = OVR_CALL_PAT (rel32 -> fake_player_ovr via thunk @ 0x200)
        // Wait: rel32 is signed 32-bit, so allocate code near `fake_player_ovr`? Even simpler:
        // write `fake_player_ovr` stub as machine code or point directly when within +/-2GiB!
        // Since heap/vec vs `.text` in the same 64-bit Windows process is >2 GiB apart if ASLR maps heap far,
        // execute a tiny RWX `VirtualAlloc` near `fake_player_ovr`? Wait — test doesn't call machine code at `fn_ovr`
        // unless we put an absolute `mov rax, addr; jmp rax` trampoline in our synthetic code buffer!
        // Let's write `[48 B8 <u64 fake_player_ovr> FF E0]` at offset 0x200 inside `code` and make it RWX?
        // Actually in unit tests, DEP only executes RWX memory; OR we can encode pure x86_64 instructions
        // right inside a `VirtualAlloc` RX/RWX buffer: `movzx eax, byte ptr [rcx + 0x120]; ret` = `0F B6 81 20 01 00 00 C3`!
        let code_size = 0x300usize;
        // Look: we avoid any `windows` dep in `team_avg_roster` by placing the 8-byte function pointer check
        // via `VirtualAlloc`? Wait: we can't call `VirtualAlloc` without `windows`, EXCEPT `HOST` tests don't need
        // `VirtualAlloc` if `fake_player_ovr` is within 2 GiB OR we test `detour_pick0`/`detour_pickn` after
        // setting `FN_PLAYER_OVR`, OR compute the `rel32` ONLY if within 32-bit range! Even better: test
        // `resolve_player_ovr_fn` with an in-buffer target offset `0x220` (`PAT_PICKN` -> `tail` -> `0x220`)
        // in one assertion, and set `FN_PLAYER_OVR` / write a tiny self-contained static `[u8; N]` in `.rdata`?
        // WAIT: in static `.data` (same PE module as `team_avg_roster` unit test EXE!), `static` bytes and
        // `fake_player_ovr` ARE inside the SAME module (< 2 GiB apart)! Let's use a `static mut CODE_BUF` or
        // check `i32::try_from((fake_player_ovr as *const () as i64) - ...)`!
        // `fake_player_ovr` is in `.text`, a `static` is in `.bss` of the exact same test binary (< 10 MB away)!
        static mut SYNTH_CODE: [u8; 0x300] = [0x90u8; 0x300];
        // SAFETY: single-threaded unit test initializes static buffer once before running init.
        let code_base = unsafe {
            let buf = &mut *std::ptr::addr_of_mut!(SYNTH_CODE);
            buf.fill(0x90);
            buf[0x00..PAT_PICK0.len()].copy_from_slice(PAT_PICK0);
            // Populate real non-zero PES2021.exe RIP-relative displacements in wildcard slots.
            buf[14..18].copy_from_slice(&[0xde, 0xa7, 0xff, 0x01]);
            buf[31..35].copy_from_slice(&[0xf1, 0xa2, 0x00, 0x02]);
            buf[0x80..0x80 + PAT_PICKN.len()].copy_from_slice(PAT_PICKN);
            buf[0x80 + 17..0x80 + 21].copy_from_slice(&[0xff, 0xfb, 0x00, 0x02]);
            let epi_off = 0x80 + PAT_PICKN.len() + 4;
            buf[epi_off..epi_off + PICKN_TAIL_EPILOGUE.len()].copy_from_slice(PICKN_TAIL_EPILOGUE);
            let disp1 = epi_off + PICKN_TAIL_EPILOGUE.len();
            let rel1 = 0x180i32 - (disp1 as i32 + 4);
            buf[disp1..disp1 + 4].copy_from_slice(&rel1.to_le_bytes());

            let ovr_off = 0x1A0;
            buf[ovr_off..ovr_off + OVR_CALL_PAT.len()].copy_from_slice(OVR_CALL_PAT);
            let disp2 = ovr_off + OVR_CALL_PAT.len();
            let disp2_abs = buf.as_ptr().add(disp2) as i64;
            let fn_abs = fake_player_ovr as *const () as i64;
            let rel2 = i32::try_from(fn_abs - (disp2_abs + 4)).expect("within +/-2GiB of .text");
            buf[disp2..disp2 + 4].copy_from_slice(&rel2.to_le_bytes());
            buf.as_ptr() as u64
        };
        TEST_CODE_BASE.with(|c| *c.borrow_mut() = (code_base, code_size));

        // Build fake PES2021 DB buffer (Exhibition mode).
        let mut db = vec![0u8; (roster::DB_CAREER_FLAG + 0x100) as usize];
        let db_base = db.as_mut_ptr() as u64;
        let tcnt_off = roster::DB_TEAM_COUNT as usize;
        db[tcnt_off..tcnt_off + 4].copy_from_slice(&1u32.to_le_bytes());
        let pcnt_off = roster::DB_FORMATION_COUNT as usize;
        db[pcnt_off..pcnt_off + 4].copy_from_slice(&4u32.to_le_bytes());

        let sig = 0x0019_C000u32;
        let team_off = roster::DB_TEAM_TABLE as usize;
        db[team_off..team_off + 4].copy_from_slice(&sig.to_le_bytes());
        let cnt_off = team_off + roster::TEAM_SQUAD_COUNT_OFFSET as usize;
        db[cnt_off..cnt_off + 2].copy_from_slice(&4u16.to_le_bytes());

        let keys = [
            (1u64 << 32) | 10,
            (2u64 << 32) | 20,
            (3u64 << 32) | 30,
            (4u64 << 32) | 40,
        ];
        let slot0_off = team_off + roster::TEAM_SQUAD_OFFSET as usize;
        for (i, &k) in keys.iter().enumerate() {
            db[slot0_off + i * 8..slot0_off + (i + 1) * 8].copy_from_slice(&k.to_le_bytes());
        }

        // CB@60, CMF@80, GK@84, CF@90 -> team Q1 70.0 -> drops CB@60, keeps CMF@80, GK@84, CF@90 -> [85, 90, 80, 84].
        let specs = [(60u8, 1u32), (80, 5), (84, 0), (90, 12)];
        for (i, &(ovr, pos)) in specs.iter().enumerate() {
            let p = i * (roster::PLAYER_REC_STRIDE as usize);
            db[p] = 0xAA;
            let dw = (pos << roster::PLAYER_REG_POS_SHIFT) | 0x0123_4567;
            let off = p + roster::PLAYER_REG_POS_DWORD_OFFSET as usize;
            db[off..off + 4].copy_from_slice(&dw.to_le_bytes());
            db[p + roster::PLAYER_KEY_OFFSET as usize..p + roster::PLAYER_KEY_OFFSET as usize + 8]
                .copy_from_slice(&keys[i].to_le_bytes());
            db[p + FAKE_OVR_OFF] = ovr;
        }

        TEST_DB_ROOT.with(|r| *r.borrow_mut() = db_base);
        TEST_HOOK_INSTALLED.with(|h| h.borrow_mut().clear());
        TEST_LOGS.with(|l| l.borrow_mut().clear());

        let api = OreHostApi {
            abi_version: ORE_PLUGIN_ABI_VERSION,
            struct_size: std::mem::size_of::<OreHostApi>() as u32,
            game_image_base: code_base,
            game_image_size: code_size as u64,
            debug_flags: PLUGIN_DEBUG_FLAG,
            sider_dir_utf8: std::ptr::null(),
            sider_dir_len: 0,
            log: fake_log,
            mem_read: fake_read,
            mem_write: fake_write,
            readable_len: fake_readable,
            pattern_scan: fake_pattern_scan,
            hook_install: fake_hook_install,
            hook_remove: fake_hook_remove,
            bp_resolve: fake_bp_resolve,
            bp_get_base: fake_bp_base,
            bp_get: fake_bp_get,
            query_extension: fake_query_extension,
        };

        // SAFETY: `api` lives through `ore_plugin_shutdown()`.
        assert_eq!(unsafe { ore_plugin_init(&api) }, 1);
        TEST_HOOK_INSTALLED.with(|h| assert_eq!(*h.borrow(), vec![code_base, code_base + 0x80]));
        assert_eq!(
            FN_PLAYER_OVR.load(Ordering::Acquire),
            fake_player_ovr as *const () as u64
        );

        let mode6 = 6u32;
        let mode_other = 1u32;
        let zero = 0u32;
        // SAFETY: stack pointers match PES2021 `fn_pick0` / `fn_pickn` contracts.
        unsafe {
            assert_eq!(detour_pick0(&sig, &mode6, &zero), 85);
            assert_eq!(detour_pick0(&sig, &mode_other, &zero), 44);
            assert_eq!(detour_pickn(&sig, 2), 90); // ATT
            assert_eq!(detour_pickn(&sig, 1), 80); // MID
            assert_eq!(detour_pickn(&sig, 0), 84); // DEF+GK
            assert_eq!(detour_pickn(&sig, 9), 55); // unknown selector falls through
        }

        // Only 1 computation log should have fired across pick0 + 3x pickn.
        TEST_LOGS.with(|l| {
            let calc_logs = l.borrow().iter().filter(|s| s.contains("kept=3")).count();
            assert_eq!(calc_logs, 1, "logs: {:?}", *l.borrow());
        });

        ore_plugin_shutdown();
        TEST_HOOK_INSTALLED.with(|h| assert!(h.borrow().is_empty()));
    }
}
