# Apple T1 FaceTime HD Camera (`v0.9.4.p`) — Root-Cause Post-Mortem & Verified Results

**Target Hardware:** MacBook Pro 15-inch (A1707), Apple T1 (`USB\VID_05AC&PID_8600`, USB Configuration 2)  
**OS Environment:** Windows 10 x64 (Boot Camp)  
**Driver Stack:** `t1_camera_winusb.inf` (`0.9.5.1`, `oem85.inf`, `MI_00`/`MI_01`) + `t1_camera_mfsource.dll` (Custom Media Foundation Source hosted in `FrameServer`)  
**Coexistence:** Touch ID (`MI_04`/`MI_05` CDC-NCM, `MI_07` WBDI), `T1TouchIDBridge`, and `WbioSrvc` remained `Running` and untouched throughout.

---

## 1. Verified Final Metrics (`v0.9.4.p`)

* **Live Preview & Capture:** `1280x720 @ 30 fps` (`NV12`) working in UWP **Windows Camera** (`Microsoft.WindowsCamera` `2026.2610.4.0`) with face tracking and green camera LED active.
* **Decode Latency:** Reduced from **~185 ms** down to **11–19 ms** steady-state (well inside a single 33.3 ms frame window).
* **Frame Integrity:** **0 drops** across 3,150 consecutive frames (`~105 seconds`): `usb_err=0`, `trunc=0`, `ring=0`, `resync=0`, `burst_drop=0`.
* **Clean Lifecycle:** `FrameServer` demand-starts on camera open and stops cleanly after `Source_Shutdown` releases `MI_00`/`MI_01`.

---

## 2. Root Causes & Fixes

### A. Why Windows Camera Was Not Running

1. **`0xA00F429E` / `0xA00F429F` (`0x80004002` — `E_NOINTERFACE`):**
   * **Cause:** `HKLM:\SOFTWARE\Microsoft\Windows Media Foundation\Platform\EnableFrameServerMode` was set to `0`, disabling the `FrameServer` service. Modern UWP `WindowsCamera.exe` runs inside an `AppContainer` sandbox and relies on `FrameServer` to host `CustomCaptureSourceClsid` COM DLLs.
   * **Why `mfsource.log` was empty:** `C:\ProgramData\T1TouchIDBridge` lacked traverse (`RX`) permission for `ALL APPLICATION PACKAGES` and `NT SERVICE\FrameServer`, and `camera\` lacked write (`M`) permission for `NT SERVICE\FrameServer`.
   * **Fix:** Set `EnableFrameServerMode = 1` and granted traverse (`RX`) on the parent folder plus modify (`M`) strictly on `C:\ProgramData\T1TouchIDBridge\camera\` (keeping `t1_state\` and `fdr_backup\` isolated).

2. **`0xA00F429E` / `0xA00F429F` (`0xC00D36E6` — `MF_E_ATTRIBUTENOTFOUND`):**
   * **Cause:** Once `FrameServer` loaded `t1_camera_mfsource.dll`, a 1-byte typo in `T1_MF_DEVICESTREAM_STREAM_ID` (`0xff, 0x90` instead of the real SDK GUID ending in `0xff, 0xf9`) caused Frame Server's mandatory stream attribute lookup to fail and immediately invoke `Source_Shutdown`.
   * **Fix:** Corrected `T1_MF_DEVICESTREAM_STREAM_ID` to `{11bd5120-d124-446b-88e6-17060257fff9}` (`0xff, 0xf9`).

---

### B. Why There Was a ~185 ms (~5–6 Frame) Delay

* **Cause 1 (H.264 SPS Annex E Reorder Buffer):** The T1 camera's 16-byte SPS (`27640020AC56805005BA6E0404054810`) signals High Profile (`0x64`), Level 3.2 (`0x20`), `max_num_ref_frames = 1` (IPPP, zero B-frames), but its final byte `0x10` leaves `bitstream_restriction_flag = 0`. Without that flag, `CMSH264DecoderMFT` reserves the full Level 3.2 reorder window: `floor(20,480 / 3,600) = 5` frames (`5 × 33.3 ms = 167 ms` + decode ≈ **185 ms**).
* **Cause 2 (Decoder Attributes):** `CODECAPI_AVDecNumWorkerThreads = 1` must be set on `IMFTransform::GetAttributes`, and `CODECAPI_AVLowLatencyMode` requires `VT_UI4 = 1` (not `VT_BOOL`).
* **Fix:** Added an in-flight SPS bit-patcher (`RewriteHighProfileSpsZeroReorder`) rewriting the 16-byte SPS to 19 bytes (`27640020AC56805005BA6E040405483C2211A8`), explicitly setting `bitstream_restriction_flag = 1`, `max_num_reorder_frames = 0`, and `max_dec_frame_buffering = 1`, alongside the corrected MFT attributes.

---

### C. Why Broken Pixels & Blocky Smearing Appeared During Motion

* **Cause:** H.264 inter-frame (P-frame) corruption caused by dropped/truncated USB payloads during high-bitrate motion:
  1. **Single-threaded USB starvation:** `WinUsb_ReadPipe` waited 20–29 ms while software H.264 decode and `NV12` copy ran on the same thread, allowing the T1's USB FIFO to overflow.
  2. **Buffer size vs. motion frames:** High-motion AUs reached `136–152 KB` (spanning multiple `92,172 B` UVC bulk transfers), exceeding the original `128 KB` (`131,072 B`) read buffer.
  3. **No UVC `ERR` (`0x40`) drop or IDR (`NAL 5`) resync:** Corrupted/truncated P-frames were still fed to `CMSH264DecoderMFT`, smearing macroblocks until the next IDR keyframe.
  4. **Disk log I/O jitter:** Per-call `KS_KsProperty` / `GS_GetService` / `E_NOINTERFACE` logging caused I/O pauses during Photo/Video switching.
* **Fix:** Split `WinUsb_ReadPipe` onto a dedicated `ABOVE_NORMAL`-priority reader thread with a **512 KB** buffer and a 16-slot thread-safe AU ring queue (`T1AuQueue`), added UVC `ERR` / `fid`-truncation filtering with `MFT_MESSAGE_COMMAND_FLUSH` + IDR (`NAL 5`) resync, and silenced per-call diagnostic logging.

---

### D. Secondary Build & Tooling Errors Resolved

| Error | Cause | Fix |
| :--- | :--- | :--- |
| `C2078` / `C4113` on `IKsControlVtbl` | SDK `<ksproxy.h>` C struct omits `IUnknown` slots 0–2 | Defined explicit 6-slot `T1IKsControlVtbl` |
| `C2375` on `DllGetClassObject` / `DllCanUnloadNow` | `<combaseapi.h>` declares them `STDAPI` without `__declspec(dllexport)` | Used `STDAPI` + `camera_mfsource.def` exports |
| `C4701` (`auQueue` potentially uninitialized) | `/O2 /W4 /WX` flagged `goto cleanup` before `AuQueue_Init` | Added `ZeroMemory(&auQueue, sizeof(auQueue));` |
| `Rename-Item: file already exists` | Previous `.old` DLL still memory-mapped | Rotated to unique `t1_camera_mfsource.dll.old.<timestamp>` |
| Git `src refspec v0.9.4.p matches more than one` | Both branch and tag named `v0.9.4.p` | Pushed explicitly via `refs/tags/v0.9.4.p` |