# Apple T1 Touch ID Bridge for Windows Boot Camp (`touchid-bootcamp-bridge`)

## Complete Engineering Report, Version History, Milestones & Roadmap

* **Project:** Touch ID Enabler & Apple T1 Peripheral Bridge for Windows 10 Boot Camp
* **Repository:** `https://github.com/lol13-dev/touch-id-enabler-for-windows`
* **Current Version:** `v1.0.0-RC2` (Pre-Release Candidate)
* **Target OS:** Windows 10 22H2 x64 (Build 19045, Apple Boot Camp)
* **Release Artifact:** `T1TouchIDBridge-Setup.exe` (`17.31 MB`, Authenticode `CN=T1TouchIDBridgeLocal`)
* **Artifact SHA-256:** `EBE7A729215D4D6726FA261CCB56278A82E9CC02AE4659BAC04247DDB105B926`
* **Report Date:** December 31, 2026

---

## 1. Executive Summary

Apple never released Windows Boot Camp drivers for the Apple T1 Secure Enclave / Touch ID sensor on 2016–2017 Touch Bar MacBook Pros. **Apple T1 Touch ID Bridge** is a full-stack, open-source Windows Biometric Framework (WBDI) user-mode driver, cryptographic core, user-space USB/IPv6 Secure Enclave bridge, and single-file Inno Setup 6 installer that enables native **Windows Hello Fingerprint** sign-in, single-touch `Win + L` lock-screen unlock, UAC elevation, and optional **FaceTime HD Camera** coexistence on Windows 10 Boot Camp.

As of **`v1.0.0-RC2`**, the project has graduated from manual developer scripts to a signed, newcomer-ready single-file installer featuring dynamic `A1706`/`A1707` USB enumeration, a T1 hardware compatibility gate, Maintenance Mode (**Modify / Repair / Uninstall**), pre-install biometric state snapshots, and automated driver-overwrite protection.

---

## 2. Hardware Compatibility Matrix

| MacBook / PC Model | Years | Security Silicon | Status | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **MacBook Pro 15" Touch Bar (`A1707`)** | 2016–2017 (`MacBookPro13,3` / `14,3`) | **Apple T1 (`CPID:8002`)** | **Verified** | Primary development & end-to-end verified hardware (`USB\VID_05AC&PID_8600`, BridgeOS `14Y910`). |
| **MacBook Pro 13" Touch Bar (`A1706`)** | 2016–2017 (`MacBookPro13,2` / `14,2`) | **Apple T1 (`CPID:8002`)** | **Supported (Untested)** | Identical T1 silicon, USB Config 2 layout (`MI_00`–`MI_07`), CDC-NCM/SEP transport, and EFI `FDRData` path. Seeking community verification. |
| **MacBook Pro 13" Non-Touch Bar (`A1708`)** | 2016–2017 (`MacBookPro13,1` / `14,1`) | None | **Not Supported** | No T1 chip or Touch ID sensor. Blocked by installer hardware gate. |
| **Intel MacBooks (`A1989`, `A1990`, `A2141`, etc.)** | 2018–2020 | Apple **T2** | **Not Supported** | Different PCIe/VHCI/SEP architecture. Blocked by installer hardware gate. |
| **Apple Silicon (M1–M4) / Standard Windows PCs** | Any | M-series / x86 | **Not Supported** | Blocked immediately by installer hardware gate before touching `WbioSrvc`. |

---

## 3. System Architecture (`v1.0.0-RC2`)

### 3.1 Core Components

| Layer | Component / Binary | Details & Security Posture |
| :--- | :--- | :--- |
| **Cryptographic Core** | `core_rust` (`t1_touchid_core.lib`, `rust_bridge.h`) | Rust staticlib with `cbindgen` FFI enforcing `T1BI` v1.0 24-byte wire framing, IEEE 802.3 CRC-32 checks, constant-time HMAC-SHA256 verification, and `zeroize` buffer scrubbing. |
| **WBDI Driver** | `driver_c17` (`t1_touchid_wbdi.dll`, `t1_touchid_wbdi.inf`) | Pure ISO C17 Sensor, Engine, and Storage adapters compiled with `/std:c17 /W4 /WX /O2 /guard:cf /INTEGRITYCHECK`, Authenticode-signed (`CN=T1TouchIDBridgeLocal`), and audited in Ghidra (Release x64 + PDB) to confirm CFG and intact zeroization. |
| **T1 Hardware Bridge** | `T1TouchIDBridge` (`t1_live_bridge.py` + `sep_acm_helper.py`) | Hardened `LocalSystem` Win32 SCM service (`AUTO_START`, `WbioSrvc` `DependOnService = RpcSs/T1TouchIDBridge`). Serves `\\.\pipe\TouchIDBridge` (`D:(A;;GA;;;SY)(A;;GA;;;BA)`), user-space CDC-NCM (`NTH16`/`NDP16`) + IPv6 link-local TCP mux (`bkremoted:52032`, `xartstorageremoted:61500` / `record.xart`), factory `FSCl` calibration upload, `MI_07` KernelRelay v2 SEP keybag `-501` unlock (`0x18`) & ACM leases for cold-boot `0x40` catacomb restore, universal `A1706`/`A1707` enumeration, and `RotatingFileHandler` (`2 MB × 3`). |
| **Windows Biometric DB** | `A17070DB-05AC-8600-9111-543142490001.DAT` | `12,712`-byte persistent database (64-byte header + 3 × 4,216-byte slots) synced with `finger_map.json`, enforcing the Apple T1's 3-finger per-user quota and 1-click Settings **Remove** (`0x0007` → `0x0D` enclave wipe). |
| **FaceTime HD Camera (Optional)** | `MI_00`/`MI_01` (`t1_camera_winusb.inf`, `t1_camera_dshow.dll`, `t1_camera_mfsource.dll`) | Coexisting WinUSB UVC 1.5 H.264 720p camera bridge supporting both DirectShow and low-latency UWP Windows Media Foundation FrameServer with isolated `LocalService`/`UWP` ACLs. |
| **Driver Guard (Optional)** | `AppleT1SystemProtection` (`t1_protect_svc.exe`) | Enforces `DenyDeviceIDs = 1` on `VID_05AC&PID_8600` child interfaces and parent `oem5.inf` (`usbccgp.sys`) to block Windows Update overwrites. Automatically deferred (`delayed-auto`) on fresh Config 1 → Config 2 installs so PnP binds cleanly on first reboot. |
| **Single-File Installer** | `T1TouchIDBridge-Setup.exe` (Inno Setup 6) | Automates T1 hardware gate, Maintenance Mode (**Modify / Repair / Uninstall**), pre-install biometric snapshots, `T1TouchIDBridgeLocal.cer` trust (`Root` + `TrustedPublisher`), read-only Apple EFI `FDRData` extraction, USB Config 2 (`OriginalConfigurationValue = 1`), unconditional Fast Startup disable (`HiberbootEnabled = 0`), Microsoft-signed `vcruntime140` deployment, PnP INF/CAT installation, and Finish restart prompt. |

---

## 4. Complete Version History & Milestones (`v0.1.0` → `v1.0.0-RC2`)

### Versioning Scheme

* **`v0.x.y`**: Core engineering milestones building toward feature completeness.
* **`.p` suffix** (e.g., `v0.9.4.p`, `v0.9.10.p`): Provisional pre-RC hardware checkpoints on live A1707 hardware.
* **`v1.0.0-RC` / `v1.0.0-RC2`**: Packaged single-file Release Candidates for public testing and validation.
* **`v1.0.0` / `v1.0.1`**: Locked, zero-bug Windows 10 22H2 production release.
* **`v1.1.0+`**: Post-release R&D graduation (S3/S4 sleep recovery, Touch Bar coexistence, Windows 11).

### Completed Milestones

| Version | Phase / Milestone | Status | Key Deliverables & Verified Outcome |
| :--- | :--- | :--- | :--- |
| **`v0.1.0 – v0.4.0`** | Phases 1–4: Rust FFI & C17 WBDI Driver | **Complete** | Built `core_rust` (`t1_touchid_core.lib`, `cbindgen`, `T1BI` v1.0, CRC-32, constant-time HMAC-SHA256, `zeroize`), pure ISO C17 `t1_touchid_wbdi.dll` (`/std:c17 /W4 /WX /O2 /guard:cf /INTEGRITYCHECK`), signed `t1_touchid_wbdi.inf` (`oem24.inf` on `MI_07`), and passed 5/5 `test_wbdi_e2e.py`. |
| **`v0.5.0 – v0.6.0`** | Phases 5–6 (M1–M2): USB Config 2, BridgeXPC, xART & SEP | **Complete** | Unlocked USB Config 2 (`OriginalConfigurationValue = 1`, `MI_04`/`MI_05`/`MI_07`), backed up factory `FDRData`, built user-space CDC-NCM + IPv6 link-local TCP mux (`bkremoted:52032`, `xartstoraged:61500` / `record.xart`), negotiated `MI_07` KernelRelay v2 SEP keybag `-501` (`AKS_UNLOCK 0x18`) + ACM leases, and verified live enrollment + `0x40` catacomb restore. |
| **`v0.7.0 – v0.8.0`** | Phases 7A–7B & 8: Windows Hello, UAC, ACLs & Ghidra Audit | **Complete** | Persisted `WINBIO_ID_TYPE_SID` + `PayloadBlob` in `WinBioDatabase` `.DAT`, verified Windows Hello Fingerprint & UAC elevation, disabled Fast Startup (`HiberbootEnabled = 0`), hardened `C:\ProgramData\T1TouchIDBridge` ACLs, and completed the Release x64 + PDB Ghidra audit (`docs/ghidra_analysis/re_report.md`). |
| **`v0.9.1 – v0.9.3`** | Phases 7C-1 to 7C-3: Native SCM Service, Cold Boot & Cache | **Complete** | Built native `LocalSystem` Win32 SCM service (`T1TouchIDBridge`) with early `\\.\pipe\TouchIDBridge` binding, `WbioSrvc` dependency gating, 120 s cold-boot sign-in, bounded 2.0 s / 6-use single-touch match cache with `CMD_CANCEL` (`0x0005`) invalidation, and `0x2E` policy fast-path. |
| **`v0.9.4`** | Phase 7C-4 (M3–M4): Zero-PowerShell GUI UX & 3-Finger Cap | **Complete** | Enforced true Apple T1 3-finger per-user quota (`T1_STORAGE_MAX_RECORDS = 3u`, `12,712`-byte `.DAT`, `finger_map.json`), wired 1-click Windows Settings **Remove** (`0x0007` → `0x0D` enclave wipe), fixed zero-finger `WinBioLocateSensor`, and added native C17 `t1_bridge_svc.exe`. |
| **`v0.9.4.p`** | Checkpoint: FaceTime HD Camera Coexistence | **Complete** | Verified optional `MI_00` WinUSB (`oem85.inf`) UVC 1.5 H.264 720p FaceTime HD Camera (`t1_camera_dshow.dll` + low-latency UWP `t1_camera_mfsource.dll`) coexisting with Touch ID in USB Config 2. |
| **`v0.9.10.p`** | Provisional MoU: Driver Guard & S3/S4 R&D | **Complete** | Deployed `AppleT1SystemProtection` (`t1_protect_svc.exe` + `DenyDeviceIDs`), prototyped standalone `apple-t1-sleep-recovery` (`t1_wake_frst.sys`, `t1_iboot_winusb.inf`, `T1SleepRecoverySvc`, `t1_biometric_rearm.py`), authored `PRE_INSTALL_SLEEP_HIBERNATE_REPORT.md`, and locked `v1.0.x` daily use to **Cold Boot + Display-Off Idle**. |
| **`v1.0.0-RC`** | Phase 9A: Initial Release Candidate (`origin/main`) | **Complete** | Added `RotatingFileHandler` (`2 MB × 3`) in `t1_live_bridge.py`, signed declarative `t1_ncm_winusb.inf` + catalogs, and initial deployment scripts (`1ddfc86`). |
| **`v1.0.0-RC2`** | Phase 9A (M5 — **Current**) | **Verified on A1707** | Signed single-file Inno Setup 6 installer (`17.31 MB`): fixed `t1_ncm_winusb.inf` v1.0.0.1 (`MI_04` GUID `{ee4d0442-...}`), bare `WbioSrvc` GUIDs, dynamic `A1706`/`A1707` USB enumeration, bundled Microsoft-signed `vcruntime140` DLLs, deferred `delayed-auto` guard for Config 1 → Config 2 first boot, **T1 Hardware Gate**, **Maintenance Mode** barrier, pre-install state snapshots, and Finish restart prompt. |

---

## 5. Forward Roadmap (`v1.0.0` → `v1.1.0+`)

| Version | Milestone | Status | Planned Scope & Exit Criteria |
| :--- | :--- | :--- | :--- |
| **`v1.0.0` / `v1.0.1`** | Phase 9B: Windows 10 Final Production Release | **Next (In Validation)** | 1\. Publish `v1.0.0-RC2` assets (`T1TouchIDBridge-Setup.exe` + `SHA256SUMS.txt`) on GitHub Releases.<br>2. Validate a fresh Boot Camp Windows 10 install with default `testsigning off` (Config 1 → Config 2 first boot).<br>3. Confirm community test report on a 13-inch Touch Bar **`A1706`** unit.<br>4. Refresh the Release x64 Ghidra check on the final DLL, finalize the dual-boot macOS `record.xart` runbook, merge `r/v0.9.9.r` into `main`, and sign off zero-bug `v1.0.0`/`v1.0.1`. |
| **`v0.9.11`** *(formerly `v0.9.5`)* | Phase 7C-5: Touch Bar (`MI_02` / `MI_03`) Coexistence | **On Hold (Hardware)** | Parked because the primary A1707's Touch Bar display IC (`MI_03`) is physically damaged and awaiting technician repair. `MI_02` (`oem74.inf`) and `MI_03` (`oem82.inf`) are already left untouched by the installer so healthy-Touch-Bar testers can report coexistence on `v1.0.0-RC2`; active development resumes post-repair or folds into `v1.1.0+`. |
| **`v1.1.0+`** | Phase 10: Sleep/Hibernate Graduation & Next-Gen R&D | **Planned** | 1\. Root-fix S3 Sleep / S4 Hibernate wake deadlocks (`sensor_adapter.c` `WaitForSingleObject` / `ERROR_PIPE_BUSY`) and \~57 s wake latency in standalone `apple-t1-sleep-recovery`.<br>2. Add Windows 11 (23H2/24H2) ESS/VBS (`bioiso.exe` / `ngciso.exe`) compatibility.<br>3. Validate multi-Windows-account enrollment slots and Touch Bar coexistence.<br>4. Optionally port the Python bridge daemon into native Rust/C++. |

---

## 6. Engineering Guardrails & Operational Disclosures (MoU)

1. **Protect Live Biometric State:** Never delete, overwrite, or force re-enrollment on `C:\ProgramData\T1TouchIDBridge\t1_state\` (`catacomb_master.bin`, `catacomb_501.bin`, `keybag.state`, `finger_map.json`), `fdr_backup\` (`FDRData`, `record.xart`, `volume.uuid`), or `C:\Windows\System32\WinBioDatabase\A17070DB-05AC-8600-9111-543142490001.DAT`. Always maintain off-device backups.
2. **Monotonic Anti-Replay (`record.xart`) Dual-Boot Rule:** Enrolling or removing fingerprints in Windows advances the Apple T1 Secure Enclave's monotonic anti-replay counter. When dual-booting back into macOS, sign in once with your macOS password if prompted so macOS stays synchronized.
3. **Preserve Composite Parent & EFI:** Never replace the `USB\VID_05AC&PID_8600` composite parent driver (`usbccgp.sys` / `oem5.inf`) and never write to the Apple EFI System Partition at runtime (`FDRData` is read-only).
4. **Build, Signing & Power Discipline:** Keep Fast Startup disabled (`HiberbootEnabled = 0`), compile any C17 DLL changes with `/std:c17 /W4 /WX /O2 /guard:cf /INTEGRITYCHECK` signed by `CN=T1TouchIDBridgeLocal`, and validate S3/S4 kernel or pipe changes in simulation before testing on daily-driver hardware.
5. **Hardware Repair Precaution (Touch Bar IC):** When sending an `A1707`/`A1706` to a technician for Touch Bar display IC repair, **never allow the Touch ID power button to be swapped**—the Mesa sensor is cryptographically paired to the logic board's T1 chip.