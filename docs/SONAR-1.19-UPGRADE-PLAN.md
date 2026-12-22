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

### 2. Limits
Decided 2026-12-21: **Echo controls** the limits, and Sonar takes the **full 1.19 merge**.
- **Firmware:** the relay cap becomes a setting Echo can change (`probe.relay_max`, through
  the console), with a high default. LoRa-update frames get a counter of their own, so an
  update can never use up what polls and Find Best Route need. A runaway backstop stays
  compiled in.
- **Echo:** Find Best Route and relay traffic stop counting against the 30-an-hour poll
  budget, and the LoRa-update cap is raised to match the firmware.

### 3. Build checks (this PC)
- Build all three boards.
- Each app image must fit its partition with headroom. Today's V3 image is 1.67 MB, and
  1.19's MQTT code is larger.
- Each `.bin` must contain the OTA path: channel URL, `sonar-manifest-v1`, and the
  signature-check strings.
- Grep for `probe_controller_pubkey` next to `otaFromManifest`.
- Python and protocol tests (`tools/run_probe_tests.sh`). The native C++ tests can't run on
  this PC.

### 4. Bench: Sonar #001 only
- Publish build 21 on the **dev** channel.
- Echo MANAGE `ota.update` moves #001 from 20 to 21 **over the air** (no USB).
- Run the full phase 0 checklist on 21. Its settings, keys and probe approval must survive.
- Cut build 22 and have **21 update itself to 22** over the air. This proves the *new* update
  code, which is the code every field node will run afterwards. No field node gets 21 until
  this works.
- Let it run 24–48 h. Watch MQTT reconnects, heap, and the self-heal reboots upstream
  added.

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
- If 21 runs but misbehaves, rebuild 1.17.1 at a higher build number and update back over
  the air. The base differs, so it is always offered.
