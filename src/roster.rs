//! Pure PES2021 DB roster reader and above-Q1 squad ATT / MID / DEF(+GK)
//! averager.
//!
//! Queries the DB root obtained via `sider-bp` (`bp.get(0x48)`), locates the
//! team record (career direct-index vs non-career binary search over `0x690`
//! entries at `+0xADF4BC`), reads the full squad keys at `+0x14C` (count at
//! `+0x426 & 0x7F`), resolves each `0x17C`-byte player DB record directly under
//! `db_root`, reads registered position (`(*(u32*)(rec + 0x04)) >> 28`,
//! `FUN_1414cc040` case 0) + game-computed OVR (`host.player_ovr`), excludes
//! players strictly below the team-wide 1st-quartile OVR (`ovr < team_q1`),
//! and computes rounded `[overall, att, mid, def]` with GK (`pos == 0`) counted
//! toward `def`.

/// Offset passed to `host.bp_get(...)` (`[FUN_1414bc550() + 0x48]`).
pub const BP_DB_OFFSET: u32 = 0x48;

/// Team table offset from `db_root`.
pub const DB_TEAM_TABLE: u64 = 0xADF4BC;
/// Bytes per team record.
pub const TEAM_STRIDE: u64 = 0x690;
/// Active team table count offset from `db_root`.
pub const DB_TEAM_COUNT: u64 = 0xD0BCEC;
/// Max direct-index team index in career mode (`0x2EE` = 750).
pub const MAX_CAREER_TEAM_INDEX: u32 = 0x2EE;
/// Encoded team signature (`sig`) offset within a team record.
pub const TEAM_KEY_OFFSET: u64 = 0x00;
/// 14-bit team index mask (`sig & 0x3FFF`).
pub const TEAM_INDEX_MASK: u32 = 0x3FFF;
/// Full squad `u64` key array offset within a team record.
pub const TEAM_SQUAD_OFFSET: u64 = 0x14C;
/// Squad count offset within a team record (`u16 & 0x7F`).
pub const TEAM_SQUAD_COUNT_OFFSET: u64 = 0x426;
/// Sanity cap for squad entries.
pub const MAX_SQUAD_SLOTS: usize = 64;

/// Career mode flag offset from `db_root` (`2` = career).
pub const DB_CAREER_FLAG: u64 = 0x183789C;
/// Value of `DB_CAREER_FLAG` in career modes (ML / BAL).
pub const CAREER_MODE: i32 = 2;

/// `0x17C`-byte player DB record count offset from `db_root`.
pub const DB_FORMATION_COUNT: u64 = 0xD0BCE8;
/// Bytes per live player DB record (`FUN_1414c0e40`, `db_root + i * 0x17C`).
pub const PLAYER_REC_STRIDE: u64 = 0x17C;
/// Max direct-index player slot in career mode (`0x7531` = 30,001).
pub const MAX_CAREER_PLAYER_INDEX: u16 = 0x7531;
/// Composite `(lo16, hi32)` lookup key offset inside a `0x17C` player record.
pub const PLAYER_KEY_OFFSET: u64 = 0x2C;
/// Registered position (`0..=12`) packed dword offset (`FUN_1414cc040` case 0).
pub const PLAYER_REG_POS_DWORD_OFFSET: u64 = 0x04;
/// Bit shift inside `PLAYER_REG_POS_DWORD_OFFSET` holding the 4-bit position.
pub const PLAYER_REG_POS_SHIFT: u32 = 28;

/// Sanity cap for binary-search table counts.
pub const MAX_TABLE_COUNT: u32 = 65_536;

/// Sentinel low-16 squad keys (`0xFFFD`, `0xFFFE`).
pub const SENTINEL_KEYS: [u16; 2] = [0xFFFD, 0xFFFE];

/// Read-only memory + OVR evaluator abstraction so roster logic is 100%
/// unit-testable without a live game process.
pub trait MemReader {
    fn read_bytes(&self, addr: u64, dst: &mut [u8]) -> bool;

    fn player_ovr(&self, player_rec: u64) -> Option<u8>;

    fn read_u8(&self, addr: u64) -> Option<u8> {
        let mut buf = [0u8; 1];
        self.read_bytes(addr, &mut buf).then_some(buf[0])
    }

    fn read_u16(&self, addr: u64) -> Option<u16> {
        let mut buf = [0u8; 2];
        self.read_bytes(addr, &mut buf)
            .then(|| u16::from_le_bytes(buf))
    }

    fn read_u32(&self, addr: u64) -> Option<u32> {
        let mut buf = [0u8; 4];
        self.read_bytes(addr, &mut buf)
            .then(|| u32::from_le_bytes(buf))
    }

    fn read_i32(&self, addr: u64) -> Option<i32> {
        let mut buf = [0u8; 4];
        self.read_bytes(addr, &mut buf)
            .then(|| i32::from_le_bytes(buf))
    }

    fn read_u64(&self, addr: u64) -> Option<u64> {
        let mut buf = [0u8; 8];
        self.read_bytes(addr, &mut buf)
            .then(|| u64::from_le_bytes(buf))
    }
}

/// Read the registered position (`0..=12`) from a `0x17C` player DB record.
#[must_use]
pub fn read_registered_position(mem: &dyn MemReader, player_rec: u64) -> Option<u8> {
    mem.read_u32(player_rec + PLAYER_REG_POS_DWORD_OFFSET)
        .map(|w| (w >> PLAYER_REG_POS_SHIFT) as u8)
}

/// Three-line bucket for PES2021 registered positions (`0..=12`), with GK
/// counted toward `Def`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PositionGroup {
    Def,
    Mid,
    Att,
}

/// Map a PES2021 registered position (`0..=12`) to its 3-way bucket.
///
/// - `0..=3` (GK, CB, LB, RB) -> `Def`
/// - `4..=8` (DMF, CMF, LMF, RMF, AMF) -> `Mid`
/// - `9..=12` (LWF, RWF, SS, CF) -> `Att`
#[must_use]
pub const fn classify_position(pos: u8) -> Option<PositionGroup> {
    match pos {
        0..=3 => Some(PositionGroup::Def),
        4..=8 => Some(PositionGroup::Mid),
        9..=12 => Some(PositionGroup::Att),
        _ => None,
    }
}

/// Summary of a computed above-Q1 roster team average.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RosterAvg {
    /// `[overall, att, mid, def]`, clamped `0..=99`.
    pub indices: [u8; 4],
    pub squad_count: usize,
    pub resolved_count: usize,
    pub kept_count: usize,
    /// Twice the exact team-wide 1st-quartile OVR (`2 * Q1`), avoiding floats.
    pub q1_x2: u16,
    pub att_count: usize,
    pub mid_count: usize,
    pub def_count: usize,
    pub career_mode: bool,
}

/// Diagnostic details when `compute_roster_avg` falls back to the game's XI path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RosterFallback {
    pub reason: &'static str,
    pub career_mode: bool,
    pub team_count: u32,
    pub player_rec_count: u32,
    pub squad_count: usize,
}

fn split_key(key: u64) -> (u16, u32) {
    ((key & 0xFFFF) as u16, (key >> 32) as u32)
}

/// Locate a `0x690`-byte team record (`FUN_1414c1120` + `FUN_1414bdd20`).
#[must_use]
pub fn find_team_record(
    mem: &dyn MemReader,
    db_root: u64,
    sig: u32,
    career_mode: bool,
    team_count: u32,
) -> Option<u64> {
    let table = db_root.checked_add(DB_TEAM_TABLE)?;
    if career_mode {
        let idx = sig & TEAM_INDEX_MASK;
        if idx > MAX_CAREER_TEAM_INDEX {
            return None;
        }
        return table.checked_add(u64::from(idx) * TEAM_STRIDE);
    }

    let n = team_count.min(MAX_TABLE_COUNT) as usize;
    if n == 0 {
        return None;
    }
    let target_key = (sig & TEAM_INDEX_MASK, sig & !TEAM_INDEX_MASK);
    let mut base = 0usize;
    let mut rem = n;
    while rem > 0 {
        let mid = rem / 2;
        let rec = table.checked_add(((base + mid) as u64) * TEAM_STRIDE)?;
        let entry_sig = mem.read_u32(rec + TEAM_KEY_OFFSET)?;
        let entry_key = (entry_sig & TEAM_INDEX_MASK, entry_sig & !TEAM_INDEX_MASK);
        if entry_key < target_key {
            base += mid + 1;
            rem -= mid + 1;
        } else {
            rem = mid;
        }
    }
    if base < n {
        let rec = table.checked_add((base as u64) * TEAM_STRIDE)?;
        if mem.read_u32(rec + TEAM_KEY_OFFSET) == Some(sig) {
            return Some(rec);
        }
    }
    None
}

/// Locate a `0x17C`-byte player DB record under `db_root` (`FUN_1414c0e40`).
#[must_use]
pub fn find_player_record(
    mem: &dyn MemReader,
    db_root: u64,
    key: u64,
    career_mode: bool,
    player_rec_count: u32,
) -> Option<u64> {
    if key == 0 {
        return None;
    }
    let (key_low, key_high) = split_key(key);
    if key_high == 0 || SENTINEL_KEYS.contains(&key_low) {
        return None;
    }
    if career_mode {
        if key_low > MAX_CAREER_PLAYER_INDEX {
            return None;
        }
        return db_root.checked_add(u64::from(key_low) * PLAYER_REC_STRIDE);
    }

    let n = player_rec_count.min(MAX_TABLE_COUNT) as usize;
    if n == 0 {
        return None;
    }
    let mut base = 0usize;
    let mut rem = n;
    while rem > 0 {
        let mid = rem / 2;
        let rec = db_root.checked_add(((base + mid) as u64) * PLAYER_REC_STRIDE)?;
        let entry_key = mem.read_u64(rec + PLAYER_KEY_OFFSET)?;
        let (entry_low, entry_high) = split_key(entry_key);
        let less = entry_low < key_low || (entry_low == key_low && entry_high < key_high);
        if less {
            base += mid + 1;
            rem -= mid + 1;
        } else {
            rem = mid;
        }
    }
    if base < n {
        let rec = db_root.checked_add((base as u64) * PLAYER_REC_STRIDE)?;
        let entry_key = mem.read_u64(rec + PLAYER_KEY_OFFSET)?;
        let (entry_low, entry_high) = split_key(entry_key);
        if entry_low == key_low && entry_high == key_high {
            return Some(rec);
        }
    }
    None
}

/// Compute twice the exact team-wide 1st-quartile OVR (`2 * Q1`, median of the
/// lower half `&ovrs[..n / 2]`) after sorting `ovrs` ascending in place.
/// Returns `0` when empty, or `2 * ovrs[0]` when `n == 1`.
#[must_use]
pub fn team_q1_x2(ovrs: &mut [u8]) -> u16 {
    let n = ovrs.len();
    if n == 0 {
        return 0;
    }
    ovrs.sort_unstable();
    if n == 1 {
        return u16::from(ovrs[0]) * 2;
    }
    let half = &ovrs[..n / 2];
    let m = half.len();
    if m % 2 == 1 {
        u16::from(half[m / 2]) * 2
    } else {
        u16::from(half[m / 2 - 1]) + u16::from(half[m / 2])
    }
}

fn rounded_mean(sum: u64, count: usize, fallback: u8) -> u8 {
    if count == 0 {
        return fallback;
    }
    let c = count as u64;
    ((sum + c / 2) / c).min(99) as u8
}

/// Compute above-Q1 roster `[overall, att, mid, def]` (GK counted in `def`)
/// for team `sig` rooted at `db_root`, excluding all squad players whose OVR
/// is strictly below the team-wide 1st quartile (`ovr < team_q1`).
///
/// Returns `Err(RosterFallback)` when `db_root`/team/squad is unreadable or
/// zero valid players resolve so the host falls back seamlessly to the game's
/// original Starting-XI calculation.
pub fn compute_roster_avg(
    mem: &dyn MemReader,
    db_root: u64,
    sig: u32,
) -> Result<RosterAvg, RosterFallback> {
    if db_root == 0 {
        return Err(RosterFallback {
            reason: "null_db_root",
            career_mode: false,
            team_count: 0,
            player_rec_count: 0,
            squad_count: 0,
        });
    }

    let career_mode = mem.read_i32(db_root + DB_CAREER_FLAG) == Some(CAREER_MODE);
    let team_count = mem.read_u32(db_root + DB_TEAM_COUNT).unwrap_or(0);
    let player_rec_count = mem.read_u32(db_root + DB_FORMATION_COUNT).unwrap_or(0);

    let Some(team_rec) = find_team_record(mem, db_root, sig, career_mode, team_count) else {
        return Err(RosterFallback {
            reason: "team_not_found",
            career_mode,
            team_count,
            player_rec_count,
            squad_count: 0,
        });
    };

    let Some(raw_count) = mem.read_u16(team_rec + TEAM_SQUAD_COUNT_OFFSET) else {
        return Err(RosterFallback {
            reason: "unreadable_squad_count",
            career_mode,
            team_count,
            player_rec_count,
            squad_count: 0,
        });
    };
    let squad_count = usize::from(raw_count & 0x7F).min(MAX_SQUAD_SLOTS);
    if squad_count == 0 {
        return Err(RosterFallback {
            reason: "empty_squad",
            career_mode,
            team_count,
            player_rec_count,
            squad_count: 0,
        });
    }

    let mut players: [(u8, Option<PositionGroup>); MAX_SQUAD_SLOTS] = [(0, None); MAX_SQUAD_SLOTS];
    let mut ovrs = [0u8; MAX_SQUAD_SLOTS];
    let mut resolved_count = 0usize;

    for slot in 0..squad_count {
        let Some(key) = mem.read_u64(team_rec + TEAM_SQUAD_OFFSET + (slot as u64) * 8) else {
            continue;
        };
        let Some(player_rec) = find_player_record(mem, db_root, key, career_mode, player_rec_count)
        else {
            continue;
        };
        let Some(ovr) = mem
            .player_ovr(player_rec)
            .filter(|&v| (1..=99).contains(&v))
        else {
            continue;
        };
        let Some(pos) = read_registered_position(mem, player_rec) else {
            continue;
        };

        players[resolved_count] = (ovr, classify_position(pos));
        ovrs[resolved_count] = ovr;
        resolved_count += 1;
    }

    if resolved_count == 0 {
        return Err(RosterFallback {
            reason: "zero_resolved",
            career_mode,
            team_count,
            player_rec_count,
            squad_count,
        });
    }

    let q1_x2 = team_q1_x2(&mut ovrs[..resolved_count]);

    let mut total_sum = 0u64;
    let mut kept_count = 0usize;
    let mut att_sum = 0u64;
    let mut att_count = 0usize;
    let mut mid_sum = 0u64;
    let mut mid_count = 0usize;
    let mut def_sum = 0u64;
    let mut def_count = 0usize;

    for &(ovr, group) in &players[..resolved_count] {
        if u16::from(ovr) * 2 < q1_x2 {
            continue;
        }
        total_sum += u64::from(ovr);
        kept_count += 1;
        match group {
            Some(PositionGroup::Att) => {
                att_sum += u64::from(ovr);
                att_count += 1;
            }
            Some(PositionGroup::Mid) => {
                mid_sum += u64::from(ovr);
                mid_count += 1;
            }
            Some(PositionGroup::Def) => {
                def_sum += u64::from(ovr);
                def_count += 1;
            }
            None => {}
        }
    }

    let overall = rounded_mean(total_sum, kept_count, 0);
    let att = rounded_mean(att_sum, att_count, overall);
    let mid = rounded_mean(mid_sum, mid_count, overall);
    let def = rounded_mean(def_sum, def_count, overall);

    Ok(RosterAvg {
        indices: [overall, att, mid, def],
        squad_count,
        resolved_count,
        kept_count,
        q1_x2,
        att_count,
        mid_count,
        def_count,
        career_mode,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAKE_OVR_OFF: u64 = 0x120;

    struct FakeMem {
        base: u64,
        bytes: Vec<u8>,
    }

    impl FakeMem {
        fn new(base: u64, len: usize) -> Self {
            Self {
                base,
                bytes: vec![0u8; len],
            }
        }

        fn write_u8(&mut self, addr: u64, v: u8) {
            let off = (addr - self.base) as usize;
            self.bytes[off] = v;
        }

        fn write_u16(&mut self, addr: u64, v: u16) {
            let off = (addr - self.base) as usize;
            self.bytes[off..off + 2].copy_from_slice(&v.to_le_bytes());
        }

        fn write_u32(&mut self, addr: u64, v: u32) {
            let off = (addr - self.base) as usize;
            self.bytes[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }

        fn write_i32(&mut self, addr: u64, v: i32) {
            let off = (addr - self.base) as usize;
            self.bytes[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }

        fn write_u64(&mut self, addr: u64, v: u64) {
            let off = (addr - self.base) as usize;
            self.bytes[off..off + 8].copy_from_slice(&v.to_le_bytes());
        }

        fn put_player(&mut self, db_root: u64, rec_idx: usize, key: u64, ovr: u8, pos: u8) {
            let rec = db_root + (rec_idx as u64) * PLAYER_REC_STRIDE;
            self.write_u8(rec, 0xFF);
            let packed = (u32::from(pos & 0x0F) << PLAYER_REG_POS_SHIFT) | 0x05A5_5A5A;
            self.write_u32(rec + PLAYER_REG_POS_DWORD_OFFSET, packed);
            self.write_u64(rec + PLAYER_KEY_OFFSET, key);
            self.write_u8(rec + FAKE_OVR_OFF, ovr);
        }
    }

    impl MemReader for FakeMem {
        fn read_bytes(&self, addr: u64, dst: &mut [u8]) -> bool {
            let Some(off) = addr.checked_sub(self.base) else {
                return false;
            };
            let Ok(off) = usize::try_from(off) else {
                return false;
            };
            let Some(end) = off.checked_add(dst.len()) else {
                return false;
            };
            let Some(slice) = self.bytes.get(off..end) else {
                return false;
            };
            dst.copy_from_slice(slice);
            true
        }

        fn player_ovr(&self, player_rec: u64) -> Option<u8> {
            self.read_u8(player_rec + FAKE_OVR_OFF)
        }
    }

    #[test]
    fn career_full_roster_averages_all_25_players_with_gk_in_def() {
        let db = 0x0010_0000u64;
        let mut mem = FakeMem::new(db, (DB_CAREER_FLAG + 0x100) as usize);
        mem.write_i32(db + DB_CAREER_FLAG, CAREER_MODE);

        let sig = (3u32 << 16) | 7u32;
        let team = db + DB_TEAM_TABLE + 7 * TEAM_STRIDE;

        // 25 players: Starting XI (90s) + 14 lower-rated reserves; 2 GK, 7 DF, 9 MF, 7 FW.
        let roster: [(u8, u8); 25] = [
            (90, 0),
            (90, 1),
            (90, 1),
            (90, 2),
            (90, 3),
            (90, 4),
            (90, 5),
            (90, 8),
            (90, 9),
            (90, 10),
            (90, 12),
            (70, 0), // GK #2 -> counted in DEF
            (70, 1),
            (70, 2),
            (70, 3),
            (60, 4),
            (60, 5),
            (60, 6),
            (60, 7),
            (60, 8),
            (60, 5),
            (74, 9),
            (74, 10),
            (74, 11),
            (74, 12),
        ];

        mem.write_u16(team + TEAM_SQUAD_COUNT_OFFSET, roster.len() as u16);
        for (idx, &(ovr, pos)) in roster.iter().enumerate() {
            let key = ((1000 + idx as u64) << 32) | (idx as u64);
            mem.put_player(db, idx, key, ovr, pos);
            mem.write_u64(team + TEAM_SQUAD_OFFSET + (idx as u64) * 8, key);
        }

        let res = compute_roster_avg(&mem, db, sig).expect("career roster avg");
        assert!(res.career_mode);
        assert_eq!(res.squad_count, 25);
        assert_eq!(res.resolved_count, 25);
        // Sorted 25 OVRs: 6x60, 4x70, 4x74, 11x90 -> lower 12 = [6x60, 4x70, 2x74] -> Q1 = 65.0 (x2 = 130).
        // Excludes 6x60 (MID reserves), keeps 19 players (7 ATT, 3 MID, 9 DEF+GK).
        assert_eq!(res.q1_x2, 130);
        assert_eq!(res.kept_count, 19);
        assert_eq!(res.att_count, 7);
        assert_eq!(res.mid_count, 3);
        assert_eq!(res.def_count, 9);
        assert_eq!(res.indices, [82, 81, 90, 81]);
    }

    #[test]
    fn non_career_binary_searches_teams_by_full_sig_and_players_at_db_root() {
        let db = 0x0020_0000u64;
        let mut mem = FakeMem::new(db, (DB_CAREER_FLAG + 0x100) as usize);
        mem.write_i32(db + DB_CAREER_FLAG, 0); // Exhibition / non-career

        // Real Exhibition team signatures observed in ore.log: low14 == 0, upper bits differ.
        let team_sigs = [0x0019_0000u32, 0x0019_C000u32, 0x002B_4000u32];
        mem.write_u32(db + DB_TEAM_COUNT, team_sigs.len() as u32);
        for (i, &tsig) in team_sigs.iter().enumerate() {
            let rec = db + DB_TEAM_TABLE + (i as u64) * TEAM_STRIDE;
            mem.write_u32(rec + TEAM_KEY_OFFSET, tsig);
        }

        // Player records under db_root sorted by (lo16, hi32)
        let p_keys = [
            (0xA001u64 << 32) | 10,
            (0xB002u64 << 32) | 20,
            (0xC003u64 << 32) | 30,
        ];
        mem.write_u32(db + DB_FORMATION_COUNT, p_keys.len() as u32);
        mem.put_player(db, 0, p_keys[0], 80, 0); // GK -> DEF
        mem.put_player(db, 1, p_keys[1], 84, 5); // CMF -> MID
        mem.put_player(db, 2, p_keys[2], 88, 12); // CF -> ATT

        let liverpool = db + DB_TEAM_TABLE + TEAM_STRIDE;
        mem.write_u16(liverpool + TEAM_SQUAD_COUNT_OFFSET, 3);
        for (slot, &pk) in p_keys.iter().enumerate() {
            mem.write_u64(liverpool + TEAM_SQUAD_OFFSET + (slot as u64) * 8, pk);
        }

        let res = compute_roster_avg(&mem, db, 0x0019_C000).expect("exhibition roster avg");
        assert!(!res.career_mode);
        // [80, 84, 88] -> lower half [80] -> Q1 = 80 (x2 = 160); keeps all 3.
        assert_eq!(res.q1_x2, 160);
        assert_eq!(res.kept_count, 3);
        assert_eq!(res.indices, [84, 88, 84, 80]);

        // Unmatched team sig falls back cleanly with team_not_found.
        let err = compute_roster_avg(&mem, db, 0x0099_0000).unwrap_err();
        assert_eq!(err.reason, "team_not_found");
    }

    #[test]
    fn empty_bucket_falls_back_to_overall_and_empty_squad_returns_err() {
        let db = 0x0030_0000u64;
        let mut mem = FakeMem::new(db, (DB_CAREER_FLAG + 0x100) as usize);
        mem.write_i32(db + DB_CAREER_FLAG, CAREER_MODE);

        let team = db + DB_TEAM_TABLE;
        assert_eq!(
            compute_roster_avg(&mem, db, 0).unwrap_err().reason,
            "empty_squad"
        );
        assert_eq!(
            compute_roster_avg(&mem, 0, 0).unwrap_err().reason,
            "null_db_root"
        );

        // 1 GK(80), 1 CB(80), 1 CMF(84), no attackers -> Q1 = 80 (all 3 kept).
        // ATT falls back to overall (81).
        mem.write_u16(team + TEAM_SQUAD_COUNT_OFFSET, 3);
        mem.put_player(db, 0, 1u64 << 32, 80, 0);
        mem.put_player(db, 1, (2u64 << 32) | 1, 80, 1);
        mem.put_player(db, 2, (3u64 << 32) | 2, 84, 5);
        mem.write_u64(team + TEAM_SQUAD_OFFSET, 1u64 << 32);
        mem.write_u64(team + TEAM_SQUAD_OFFSET + 8, (2u64 << 32) | 1);
        mem.write_u64(team + TEAM_SQUAD_OFFSET + 16, (3u64 << 32) | 2);

        let res = compute_roster_avg(&mem, db, 0).expect("partial buckets");
        assert_eq!(res.q1_x2, 160);
        assert_eq!(res.kept_count, 3);
        assert_eq!(res.att_count, 0);
        assert_eq!(res.indices, [81, 81, 84, 80]);
    }

    #[test]
    fn q1_filter_handles_odd_even_half_and_ties() {
        assert_eq!(team_q1_x2(&mut []), 0);
        assert_eq!(team_q1_x2(&mut [77]), 154);
        assert_eq!(team_q1_x2(&mut [90, 60, 80, 70]), 130); // lower=[60,70] -> 65.0
        assert_eq!(team_q1_x2(&mut [90, 60, 75, 80, 75]), 135); // lower=[60,75] -> 67.5
        assert_eq!(team_q1_x2(&mut [90, 60, 85, 70, 80, 70]), 140); // lower=[60,70,70] -> 70.0

        let db = 0x0040_0000u64;
        let mut mem = FakeMem::new(db, (DB_CAREER_FLAG + 0x100) as usize);
        mem.write_i32(db + DB_CAREER_FLAG, CAREER_MODE);
        let team = db + DB_TEAM_TABLE;

        // 4 players [60, 70, 80, 90]: Q1=65.0 (x2=130), excludes 60, keeps 3.
        let r4_roster = [(60u8, 1u8), (70, 2), (80, 5), (90, 12)];
        mem.write_u16(team + TEAM_SQUAD_COUNT_OFFSET, r4_roster.len() as u16);
        for (i, &(ovr, pos)) in r4_roster.iter().enumerate() {
            let key = ((10 + i as u64) << 32) | (i as u64);
            mem.put_player(db, i, key, ovr, pos);
            mem.write_u64(team + TEAM_SQUAD_OFFSET + (i as u64) * 8, key);
        }
        let r4 = compute_roster_avg(&mem, db, 0).expect("4 players");
        assert_eq!(r4.q1_x2, 130);
        assert_eq!(r4.kept_count, 3);
        assert_eq!(r4.indices, [80, 90, 80, 70]);

        // 5 players [60, 75, 75, 80, 90]: Q1=67.5 (x2=135), excludes 60, keeps 4.
        let r5_roster = [(60u8, 1u8), (75, 2), (75, 5), (80, 6), (90, 12)];
        mem.write_u16(team + TEAM_SQUAD_COUNT_OFFSET, r5_roster.len() as u16);
        for (i, &(ovr, pos)) in r5_roster.iter().enumerate() {
            let key = ((20 + i as u64) << 32) | (i as u64);
            mem.put_player(db, i, key, ovr, pos);
            mem.write_u64(team + TEAM_SQUAD_OFFSET + (i as u64) * 8, key);
        }
        let r5 = compute_roster_avg(&mem, db, 0).expect("5 players");
        assert_eq!(r5.q1_x2, 135);
        assert_eq!(r5.kept_count, 4);
        assert_eq!(r5.indices, [80, 90, 78, 75]);

        // 6 players [60, 70, 70, 80, 85, 90]: lower=[60,70,70], Q1=70 (x2=140), ties kept (kept=5).
        let r6_roster = [(60u8, 1u8), (70, 2), (70, 5), (80, 6), (85, 11), (90, 12)];
        mem.write_u16(team + TEAM_SQUAD_COUNT_OFFSET, r6_roster.len() as u16);
        for (i, &(ovr, pos)) in r6_roster.iter().enumerate() {
            let key = ((30 + i as u64) << 32) | (i as u64);
            mem.put_player(db, i, key, ovr, pos);
            mem.write_u64(team + TEAM_SQUAD_OFFSET + (i as u64) * 8, key);
        }
        let r6 = compute_roster_avg(&mem, db, 0).expect("6 players ties");
        assert_eq!(r6.q1_x2, 140);
        assert_eq!(r6.kept_count, 5);
        assert_eq!(r6.indices, [79, 88, 75, 70]);

        // All equal [72, 72, 72, 72]: Q1=72 (x2=144), all 4 kept.
        let eq_roster = [(72u8, 0u8), (72, 1), (72, 5), (72, 12)];
        mem.write_u16(team + TEAM_SQUAD_COUNT_OFFSET, eq_roster.len() as u16);
        for (i, &(ovr, pos)) in eq_roster.iter().enumerate() {
            let key = ((40 + i as u64) << 32) | (i as u64);
            mem.put_player(db, i, key, ovr, pos);
            mem.write_u64(team + TEAM_SQUAD_OFFSET + (i as u64) * 8, key);
        }
        let r_eq = compute_roster_avg(&mem, db, 0).expect("all equal");
        assert_eq!(r_eq.q1_x2, 144);
        assert_eq!(r_eq.kept_count, 4);
        assert_eq!(r_eq.indices, [72, 72, 72, 72]);
    }
}
