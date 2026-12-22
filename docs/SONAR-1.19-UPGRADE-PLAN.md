# Sonar 1.19 upgrade plan

**Goal:** bring the original observer firmware (agessaman/MeshCore `observer-firmware`, now
MeshCore 1.19.0) into Sonar, and lift the limits that stop a Sonar node from polling while it
carries LoRa updates. Nothing a deployed node does today may break, and the update path must
keep working on every node at every step, because a node that can't update over the air
means a trip to the site.

Status: PLAN, drafted 2026-12-21. Nothing built yet.

## Where things stand

| | |
|---|---|
| Sonar today | v1.17.1.20 (#001), v1.17.1.19 dev (Royal Oaks SNR, Lakeside) |
| Upstream | v1.19.0 (merged as PR #116), **904 commits** past our base |
| Our changes | 36 commits, 41 files, ~8,300 lines (probe, relay, console, signed OTA, screen) |
| Trial merge | **17 files conflict** (list below) |

What the trial merge showed:

- **Update code moved upstream.** Manifest OTA left `ESP32Board.cpp` for a file of its own
  (`cda9f867`), and upstream added release channels (native / stable / dev / poll) that point
  at agessaman's servers. Our signed-manifest checks (compiled-in key, refusing the
  `-merged` image, retrying the task spawn) must be carried into the new file. A Sonar node
  must never be able to install a stock image. **This is the riskiest step.**
- **MQTT bridge rewritten:** +2,846 / −1,136 lines, plus new self-heal and bridge-control
  code. Our probe and relay hooks sit inside it.
- **Settings are safe if we leave their layout alone.** Node settings are JSON
  (`/prefs.json`, ours under a `probe` key). Wi-Fi and MQTT live in the binary
  `/mqtt_prefs`, which we never changed. Upstream migrates that file from the same base we
  started from, which is the same upgrade every stock observer makes. Rule: **no Sonar edits
  to the `MQTTPrefs` layout, ever.**
- **The first update is offered correctly.** The old firmware treats a different base version
  (1.17.1 → 1.19.0) as always newer. It refuses any manifest that flags a partition change,
  and the ESP32 platform and partition tables are unchanged for V3, V4 and G2.
- **Screen code moved:** `simple_repeater/UITask.h` was deleted upstream when the UI was
  refactored. The rflab.io brand block and Sonar status line have to be ported.

Conflicting files: `.gitignore`, `README.md`, `simple_repeater/MyMesh.{cpp,h}`,
`simple_repeater/UITask.h`, `simple_room_server/MyMesh.cpp`, `src/MeshCore.h`,
`CommonCLI.h`, `CommonCLI_Observer.cpp`, `ESP32Board.{cpp,h}`, `MQTTDefaults.h`,
`MQTTPresets.h`, `bridges/MQTTBridge.cpp`, `esp32/WebConfigServer.cpp`,
`ui/server/UITask.cpp`, `test_mqtt_topic_router.cpp`.

## The limits, as they are today

| Where | Limit | Counts | Notes |
|---|---|---|---|
| Firmware | `PROBE_DEFAULT_MAX_PER_HOUR` 60 | probe sessions (polls) | can be changed with `probe.max_hr` |
| Firmware | `PROBE_RELAY_MAX_PER_HOUR` **120, compiled in** | **every** relay frame | LoRa-update frames, Find Best Route traces and relay recovery all share it |
| Firmware | packet guard = 8 × session budget | every probe packet | runaway backstop |
| Echo | `max_per_hour` 30 per probe | polls **plus Find Best Route / relay** | `_not_ota` leaves out only `purpose=ota` |
| Echo | `OTA_RELAY_MAX_PER_HOUR` 100 (Speed-Run 120) | LoRa-update frames | 589 frames for one update = ~6 h at best |

## Phases

### 0. Freeze and baseline
- Nodes in the field stay as they are until phase 6.
- Write down a checklist of what v1.17.1.20 does on #001, so phase 4 has something to
  compare against: polls (direct + flood), guest and admin login, sealed password, remote
  CLI and console, clock sync, neighbours, relay TX, Find Best Route, rotate-key / revoke,
  MANAGE `ota.check` / `ota.update`, web config, OLED, MQTT reconnect, reboot persistence.
- Tag `pre-1.19` on dev.

### 1. Merge on a branch of its own
- New branch `sonar-1.19` from dev, merged with `upstream/observer-firmware`. dev stays
  releasable throughout.
- Resolve the 17 conflicts. Upstream's code is the starting point; our features are
  re-applied on top.
- **Update path:**
  - Port the signed-manifest checks into upstream's new OTA file.
  - Every `otaFromManifest` call site resolves the key through one definition.
  - Lock upstream's stable / dev / poll channels to the Sonar channel. Refused, not hidden.
- Version: `v1.19.0.<build>-observer-sonar-<hash>`, with the build number continuing from
  21.

### 2. Limits — DONE 2026-12-21
Decided 2026-12-21: **Echo controls** the limits, and Sonar takes the **full 1.19 merge**.
- **Firmware:** two relay pools. Update frames (signed `"pool":"ota"`) get 1200/hour;
  everything else gets 240/hour (was one shared 120).
  - Both are settable over the console: `set probe.relaymax N` / `set probe.otamax N`.
  - A one-a-second backstop (3600/hour) is compiled in.
- **Echo:** Find Best Route, relay recovery and updates are off the poll budget.
  - Settings: `probe_relay_max_per_hour` (200), `probe_ota_relay_max_per_hour` (1000).
  - Each is clamped to the node's firmware: 1.19+ Sonar 240 / 1200; older Sonar 100
    update, with relay + update together under 110.

### 3. Build checks (this PC) — DONE 2026-12-21
Dry run of `release-sonar.sh 21` on the prod channel (`http://ota.rflab.io/v`): nothing
published.

| Check | V3 | V4 | G2 |
|---|---|---|---|
| Builds | 52.1 % of slot | 27.1 % | 27.6 % |
| Reduced TLS | active | not needed (PSRAM) | not needed (PSRAM) |
| Image gate | pass | pass | pass |
| Manifest signature (release tool) | pass | pass | pass |
| Flash layout = release 20 | yes | yes | no field node |

Release 20's own update code, replayed against the new manifests (signature, buffer sizes,
merged-image refusal, layout, version):
- It accepts all three.
- 1.17.1.x → v1.19.0.21 reads as "update available (new base)".

1.19 → 1.19 on Sonar is never a "channel switch" (one channel), so it uses the plain
build-number compare, the same as today.

Probe/policy/codec/secret and topic-router host tests pass.

**Both channels mirror one thing.**
- `ota.rflab.io` (#001, Richland Center) and `echo1.rflab.io` (Royal Oaks SNR, Lakeside)
  both serve the newest GitHub release of sonar-firmware.
- So publishing build 21 makes it show as "update available" on every Sonar node.
- Nothing installs it by itself: only an admin pressing Update in Echo (or a typed
  `ota update`) does.

### 4. Bench: Sonar #001 only

Do not press Update on any other Sonar node during this phase.

**Before (USB serial on #001, nothing changed):**
1. Record `ver`, `get probe.slot`, `get probe.v1`, `get probe.relaytx`, `get probe.max`,
   `get mqtt1.preset`, `get mqtt2.preset`, the radio settings, the name and neighbour
   reporting.
2. In Echo: #001 is approved and admin-capable. A poll through it works.

**20 → 21 over the air:**
3. Publish v1.19.0.21 (all three boards; manifests in the same release).
4. In Echo, `ota.check` on #001 must say "update available (new base)".
5. Press Update in Echo. Watch serial: signature OK, download progress, "write complete",
   reboot. **No USB involvement.**

**After, on 21:**
6. `ver` = `v1.19.0.21-observer-sonar-…`. Every value from step 1 is unchanged. Serial
   shows the `/mqtt_prefs` → `/mqtt.json` migration.
7. Screen: Sonar home (brand, IP, both MQTT slots, Echo Auth, TX/hr).
8. Slot 1 = rflab and connected. `ota branch dev` is refused.
9. `get probe.relaymax` = 240 (default); `get probe.otamax` = 1200 (default).
10. Through #001 from Echo, each must work: a poll, Ver-Ident, a node CLI command, a clock
    sync, Find Best Route.
11. Polls still work after Find Best Route. This needs the phase 2 Echo deployed on Hyperion.
12. `ota.check` from Echo says "up to date". Serial shows the check task's stack headroom;
    it needs well over 1 KB free.

**Soak:**
13. 24–48 h. No unexpected reboots (uptime keeps climbing), MQTT stays up, no crash report,
    free heap steady.

**21 → 22 over the air:**
14. Build and publish v1.19.0.22. Press Update. Repeat 6–12 on 22.
15. This proves the new update code itself. No field node gets 1.19 until it passes.

**Rollback drill (recommended, before any field node):**
16. Build 1.17.1 at a higher build number from `pre-1.19` and update 22 back to it over
    the air. The base differs, so it is offered.
    - Confirm it boots and keeps its probe settings, slot 1 and Wi-Fi.
    - It reads the old `/mqtt_prefs`, which 1.19 left in place.
17. Then update forward to 1.19 again.
18. This turns "we think we can roll back" into a tested path, for nodes that are hours away.

### 5. LoRa updates through #001
- A Speed-Run from #001 to a bench target with the new limits in place. Polling through #001
  must keep working while it runs.

### 6. Field nodes, one at a time
- Order: Royal Oaks SNR, then Lakeside (offline since 13:07 today, along with Lake Edge
  Obs, so the site looks down).
- Update one node, wait for it to come back on the new version, run the checklist remotely,
  and only then move to the next.

## Rollback
- No A/B rollback partition exists, so a bad image means a site visit. That is why phase 4
  requires 21 → 22 to work before any field node.
- If 1.19 runs but misbehaves, rebuild 1.17.1 at a higher build number and update back over
  the air. The base differs, so it is always offered.
- 1.19 moves Wi-Fi/MQTT settings to `/mqtt.json` and leaves `/mqtt_prefs` in place. A
  rolled-back node comes up with those settings as they were at upgrade time.
- Probe settings stay in `/prefs.json`. 1.19 adds only letter-only keys there.
- Step 16 of phase 4 tests this whole path on #001.
