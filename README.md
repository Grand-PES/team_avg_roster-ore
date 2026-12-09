# team_avg_roster (Ore Native C ABI Plugin)

Standalone native plugin DLL (`team_avg_roster.dll`) built against `OreHostApi` v2 (`ore-plugin-abi`).

Overrides PES 2021's Starting-XI `team_avg` evaluation with above-Q1 (top ~75%) full-roster averages (`[overall, att, mid, def]`, with GK counted toward `def`).

## Usage (`ore.ini` / `sider.ini`)

```ini
[sider]
plugin.module = "team_avg_roster.dll"
```

Place the compiled `team_avg_roster.dll` into `<sider_dir>\plugins\team_avg_roster.dll`.
Set `debug = 4096` to log resolved DB counts, Q1 cutoff, and computed `[ovr, att, mid, def]` indices.

## Build (as a submodule under `ore/plugins/team_avg_roster`)

```sh
cargo test --manifest-path plugins/team_avg_roster/Cargo.toml
cargo build --release --manifest-path plugins/team_avg_roster/Cargo.toml
```

Output DLL: `plugins/team_avg_roster/target/x86_64-pc-windows-msvc/release/team_avg_roster.dll`.
