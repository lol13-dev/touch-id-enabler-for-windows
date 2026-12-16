# Dual-Boot macOS & Windows Touch ID Hygiene (`v0.9.7`)

## 1. Why macOS and Windows Maintain Separate Touch ID Enrollments

On the MacBook Pro A1707, the **Apple T1** (`USB\VID_05AC&PID_8600`) runs `bridgeOS` (`sepOS` + `bkremoted` + `xartstoraged`) as a cryptographic coprocessor without permanent internal user template storage:

1. **One Shared Hardware `xART` Counter:** Apple's eXtended Anti-Replay Technology (`xART`) enforces rollback protection using **one single monotonic counter inside physical T1 silicon**. Every enrollment or deletion on *either* OS increments that counter and writes `record.xart` only to the currently booted OS.
2. **OS-Bound Catacomb Blobs:** Biometric templates (`catacomb_master.bin` and `catacomb_501.bin`) are cryptographically sealed to the booted OS's keybag (`keybag.state`), volume UUID (`volume.uuid`), and credential store (`WinBioDatabase\A17070DB-05AC-8600-9111-543142490001.DAT` on Windows vs. macOS `BiometricKit`).
3. **Shared Static Factory Calibration (`FDRData`):** Both OSes read static sensor calibration (`EFI\APPLE\EMBEDDEDOS\FDRData`). Windows reads strictly from its offline copy (`C:\ProgramData\T1TouchIDBridge\fdr_backup\FDRData`) so the shared EFI partition (`S:`) is never modified.

| Artifact | Location (Windows) | Shared Across OSes? | Behavior When Switching OSes |
| :--- | :--- | :--- | :--- |
| **`FDRData`** | `fdr_backup\FDRData` | **Yes (Read-only copy)** | Static factory calibration; never invalidated by OS switching. |
| **Silicon `xART` Counter** | Inside Apple T1 chip | **Yes (Single hardware counter)** | Increments monotonically on every Touch ID change in either OS. |
| **`record.xart`** | `fdr_backup\record.xart` | **No (Per-OS)** | Becomes stale (`0x8002`) if the other OS increments the T1 counter. |
| **`catacomb_*.bin`** | `t1_state\catacomb_*.bin` | **No (Per-OS)** | Sealed to Windows keybag/volume UUID and `record.xart` counter. |
| **`.DAT` Database** | `System32\WinBioDatabase\...0001.DAT` | **No (Windows-only)** | Maps T1 template digests to Windows user SIDs (`WINBIO_ID_TYPE_SID`). |

---

## 2. How `v0.9.7` Automatic `0x8002` Recovery Works

When you enroll or modify Touch ID in **macOS** and subsequently boot into **Windows**:

1. `T1TouchIDBridge` starts `XartStorageServer` (`[fe80::aede:48ff:fe00:1122]:61500`), loads `FDRData`, unlocks keybag `-501`, and invokes `restore_catacombs()`.
2. `bridgeOS` fetches Windows' older `record.xart` (`cmd = 100`) and rejects `LOAD_SECURE_CATACOMB` (`0x40`) with **`0x8002` (`32770`)**.
3. `restore_catacombs()` catches `0x8002` / `32770` and automatically moves only the stale replay-bound files (`catacomb_master.bin`, `catacomb_501.bin`, `finger_map.json`, and `fdr_backup\record.xart`) into `C:\ProgramData\T1TouchIDBridge\t1_state_backup_xart_<YYYYMMDD_HHMMSS>\`.
4. `fdr_backup\FDRData`, `fdr_backup\volume.uuid`, and `t1_state\keybag.state` remain untouched, and `T1TouchIDBridge` continues running cleanly.
5. Open **Settings → Accounts → Sign-in options → Fingerprint recognition (Windows Hello)**, remove the stale entry if shown, and click **Set up** to re-enroll up to 3 fingers (anchored to the T1's new `xART` counter).

---

## 3. Dual-Boot Hygiene Rules

* **Never write to the shared EFI partition (`S:`):** Keep `S:` unmounted (`mountvol S: /d`). Never copy `.xart` or catacomb files onto `EFI\APPLE\EMBEDDEDOS\`.
* **Zero-re-enrollment option:** If you keep Touch ID enrolled only on your primary OS (e.g., Windows) and sign into macOS with your password, the T1 `xART` counter never drifts and Windows Touch ID stays valid indefinitely.
* **Going Windows $\rightarrow$ macOS:** If Windows advances the T1 counter and macOS prompts for re-enrollment, open **System Settings → Touch ID & Password** in macOS and re-add your fingerprint.
