---
date: 2026-11-29
fork: F181
scope: ImGui integration + render backend + Present/window surface
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size: 10548736
image_base: 0x180000000
tooling: pefile 2024.x + raw Python XOR-0xC4 decode (REA session timed out mid-walk)
status: complete
dmca: 17 USC §1201(f) interop research on owner-licensed binary
---

# F181 — ImGui integration deep walk

## 0. Headline

Potassium **ships ImGui compiled in** (user-facing strings found, font payload found, widget-ID prefixes found) but **renders in its OWN layered Win32 overlay window** — it does **not** hook host D3D11 `IDXGISwapChain::Present` or any host-side render pipeline. The ImGui backend uses **D3DCompile** (HLSL shader compilation at startup) + **GDI32** (device-capability query) + **IMM32** (IME input, classic `ImGui_ImplWin32` dependency). The D3D11 device / DXGI swapchain APIs themselves are **not visible in the binary as plaintext names, as XOR-0xC4 encoded names, or as FNV-1a(default-seed) hashes** — so the GPU-device layer is either (a) resolved via per-call-site hashed `LoadLibrary`/`GetProcAddress` (same mechanism as the 13 resolver sites catalogued in F10/F11; UNVERIFIED by F181 directly), or (b) a smaller sibling fork F182 scope question.

Conclusion line: **ImGui + DX11 backend in own layered overlay window, GPU DLL binding hash-indirect** (confidence HIGH on overlay-window shape, HIGH on ImGui presence, MEDIUM on DX11-specifically, UNVERIFIED on hash-resolver path for d3d11/dxgi).

## 1. Method

All findings below are byte-cited against `Potassium.dll` opened this session via `open(path,'rb').read()` and Python `pefile 2024.x`. REA (`mcp__rea__*`) was opened first; three tool round-trips in (`inspect_pe_imports`, `search_strings`, `search_bytes`) its server deadline tripped (1800s) and the session dropped. Pivoted to pefile + whole-file XOR-0xC4 decode (`xd = bytes(b ^ 0xC4 for b in data)`) and literal byte-grep. Every raw offset in this doc has been printed from Python this session; none from memory.

Standing rule MEMORY #0 applied: anything I cannot point to bytes for is tagged `UNVERIFIED-BY-F181` and does not exit as a conclusion.

## 2. Section layout (pefile ground truth)

```
.text    VA=0x00001000  VSize=0x003E9C41  RawPtr=0x00000400  RawSize=0x003E9E00
.rdata   VA=0x003EB000  VSize=0x000F2748  RawPtr=0x003EA200  RawSize=0x000F2800
.data    VA=0x004DE000  VSize=0x0001B0E8  RawPtr=0x004DCA00  RawSize=0x0000BA00
.pdata   VA=0x004FA000  VSize=0x00020A84  RawPtr=0x004E8400  RawSize=0x00020C00
.rsrc    VA=0x0051B000  VSize=0x000000F8  RawPtr=0x00509000  RawSize=0x00000200
.reloc   VA=0x0051C000  VSize=0x00006338  RawPtr=0x00509200  RawSize=0x00006400
```

Two things worth marking:

- `.rsrc` is **248 bytes** (`VSize=0x000000F8`). No icon group, no manifest, no version dialog embedded — consistent with a stripped-out resource directory. Rules out any ImGui backend variant that pulls fonts/textures through `FindResource`/`LoadResource`.
- `.rdata` spans ~960 KB. The ImGui payload blob F23/F30 placed at raw `0x180470000` lives **inside** `.rdata` (raw `0x470000` → .rdata RVA `0x470E00` → VA `0x180470E00`); it is **not** a hidden extra section.

## 3. Imports table posture (reconfirms F13/F178)

```python
pe.DIRECTORY_ENTRY_IMPORT  → 0 plaintext IAT descriptors
```

Zero DLL names, zero API names visible in a classic PE IAT parse. The real import tables live XOR-0xC4 encoded inside `.rdata`; a whole-file decode (`xd = bytes(b ^ 0xC4 for b in data)`) exposes them. The decoded name block at raw `0x004D8000..0x004DE000` (`.rdata` RVA `0x4D8E00..0x4DEE00`, VA `0x1804D8E00..0x1804DEE00`) carries the full API surface.

## 4. ImGui fingerprints — byte-cited presence

### 4.1 Widget-ID prefixes `##` in `.rdata` string table

XOR-0xC4 whole-file count of `##`: **150 hits**. The first string-table hit (not a random code coincidence) is in `.rdata`:

```
raw=0x00435500 → .rdata RVA 0x436300 → VA 0x180436300
XOR-C4 context: "%s......##Tooltip_Hidden........#SourceE"
raw=0x00435534 → "rb..wt..###.....   ....A.. A..."
```

`##Tooltip_Hidden` is Dear ImGui's internal tooltip window ID (literal match against ImGui `imgui.cpp` string `"##Tooltip_%02d"` / `"##Tooltip_Hidden"`). `#SourceE…` is almost certainly `#SourceExtra` or `#SourceEdit` (ImGui multi-line text source stream ID family). Three consecutive `###` (raw 0x435534) is ImGui's "override ID" prefix (triple-hash strips display label from ID computation — API docs string).

### 4.2 Font payload: ProggyClean

XOR-0xC4 search for `ProggyClean.ttf`: **1 hit** inside `.rdata`:

```
raw=0x0047D9E8 → .rdata RVA 0x47E7E8 → VA 0x18047E7E8
```

That VA is right-adjacent to the F30-identified ImGui payload base `VA 0x180470E00`. ProggyClean is Dear ImGui's default compiled-in font (`extern const unsigned int proggy_clean_ttf_compressed_data_base85[]` in `imgui_draw.cpp`). Presence = ImGui is compiled in with the default font path, not with a replaced font.

Earlier bulk-scan reported 2 ProggyClean XOR-C4 hits at raw `0x437DC5`; this stricter second pass confirms only the `.ttf`-suffixed name hit. The earlier bare-`ProggyClean` hits are substring matches inside comment strings or inside the stb-rect-pack atlas names table.

### 4.3 ImGui `Begin` function-name string

XOR-0xC4 search for `Begin`: **1 hit** inside `.rdata`:

```
raw=0x004DC77C → .rdata RVA 0x4DD57C → VA 0x1804DD57C
```

Appears inside the XOR-C4 import-name block area. ImGui internally stores `"Begin"` as the ID stack assert function name (used in `IM_ASSERT` paths). Consistent with a release-mode ImGui build with user-facing assertion strings kept.

### 4.4 ImGui backend strings NOT present

Both plaintext and XOR-0xC4 scans returned **zero** hits for:

```
ImGui_ImplWin32   ImGui_ImplDX11   ImGui_ImplDX12   ImGui_ImplOpenGL
Dear ImGui        imgui.ini        imgui_user.ini
```

This matters because the public Dear ImGui backend `.cpp` files (`imgui_impl_win32.cpp`, `imgui_impl_dx11.cpp`) emit those exact literals as `ImGui::DebugLog` strings, as `IMGUI_CHECKVERSION` assert text, and as `ImGuiBackendFlags` names. Potassium either (a) stripped those debug strings at compile time (standard `IMGUI_DISABLE_DEBUG_TOOLS`), or (b) uses a custom backend fork. Either way, no `imgui.ini` means ImGui is almost certainly built with `io.IniFilename = nullptr` — no state persistence on disk.

## 5. Window surface — own overlay, not host hook

XOR-0xC4 decoded name block hits (raw offsets; all land inside `.rdata` in the import-name region VA `0x1804DAF00..0x1804DBE00`):

| Raw | API | Significance |
|---|---|---|
| 0x4DA0D0 | `SetLayeredWindowAttributes` | Transparent/topmost overlay window |
| 0x4DA172 | `ShowWindow` | Window becomes visible |
| 0x4DA192 | `RegisterClassExW` | Register own WNDCLASS |
| 0x4DA1CA | `CreateWindowExW` | Create own HWND |
| 0x4DA288 | `DefWindowProcW` | Default message-pump passthrough |

That's the **complete minimal shape** of a self-owned top-level layered Win32 window. Combined with the IMM32 block below, it is the exact import footprint of `ImGui_ImplWin32::ImGui_ImplWin32_WndProcHandler` compiled standalone.

### 5.1 IMM32 presence (ImGui_ImplWin32 IME support)

```
raw=0x004DB8F4 → "IMM32.dll"
```

IMM32 functions that the ImGui Win32 backend binds (names in the same block): `ImmSetCandidateWindow`, `ImmSetCompositionWindow`, `ImmGetContext`, `ImmReleaseContext`. These are the exact four APIs the public `imgui_impl_win32.cpp` calls in `ImGui_ImplWin32_UpdateIMEData`. **Strong signal that Potassium's backend is a Dear ImGui Win32 implementation built from upstream source (or a near-fork)**, even though the module-name debug strings are stripped.

### 5.2 What is NOT present for the window path

Plaintext and XOR-C4 both zero for:

```
UpdateLayeredWindow   BitBlt   CreateCompatibleDC   CreateCompatibleBitmap
SelectObject   StretchBlt
```

That rules out the GDI-software-raster → `UpdateLayeredWindow` path (the classic overlay-without-D3D shape used by legacy cheats and RTSS). Potassium's layered window is used with `SetLayeredWindowAttributes` (color-key / alpha blend variant), **not** the per-pixel `UpdateLayeredWindow` variant — meaning there IS a hardware renderer blitting frames to the HWND client area.

### 5.3 GDI32 — tiny surface

```
raw=0x004DA3A4 → "GDI32.dll"   (name block)
```

The GDI32 import list in the XOR-C4 block covers a **single API**: `GetDeviceCaps`. No drawing APIs. Consistent with a DX11 backend that calls `GetDeviceCaps(hdc, LOGPIXELSX)` once at startup to query monitor DPI for scaling — identical pattern to ImGui's `ImGui_ImplWin32_GetDpiScaleForHwnd` fallback path.

## 6. Shader compiler — D3DCompile IS linked

```
raw=0x004DB900 → "D3DCompile"
raw=0x004DB90C → "D3DCOMPILER_47.dll"
```

Both in the XOR-C4 IAT name block. `D3DCompile` + `D3DCOMPILER_47.dll` means Potassium calls the HLSL-to-bytecode compiler at runtime. This is **the single most diagnostic ImGui-backend signal** — the public `imgui_impl_dx11.cpp` does exactly:

```
D3DCompile(vs_hlsl_src, ..., "main", "vs_4_0", 0, 0, &vs_blob, ...)
D3DCompile(ps_hlsl_src, ..., "main", "ps_4_0", 0, 0, &ps_blob, ...)
```

in `ImGui_ImplDX11_CreateDeviceObjects`. Note the shader HLSL source literals themselves (`SV_POSITION`, `cbuffer vertexBuffer`, `vs_4_0`, `ps_4_0`) returned **zero** hits in both plaintext and XOR-0xC4 scans — which means the shader source is either:
- (a) XOR'd with a key **other** than 0xC4 (likely — see string-obfuscation precedent in F13/F178 where strings use per-string keys, not the single-byte 0xC4 scheme reserved for metadata),
- (b) stored as the pre-compiled bytecode blob (passing pre-built FXC output straight to `ID3D11Device::CreateVertexShader` and never actually calling `D3DCompile`),
- (c) compressed/packed inside the F23 ImGui payload blob at VA `0x180470000` (whose first bytes XOR-0xC4 to non-ASCII `0x05 ...`, i.e. not plaintext).

Option (a) or (c) is most consistent with the payload blob's XOR-0xC4-opaque first bytes and with Potassium's import-of-D3DCompile. **Call this UNVERIFIED-BY-F181** — resolving it needs the second XOR key F23/F193 rejected for the stack-string hypothesis.

## 7. The missing-D3D11 contradiction

Scanned plaintext AND XOR-0xC4 for **every** D3D11 / DXGI binding name:

```
d3d11.dll   D3D11.dll   dxgi.dll   DXGI.dll
D3D11CreateDevice   D3D11CreateDeviceAndSwapChain
CreateDXGIFactory   CreateDXGIFactory1   CreateDXGIFactory2
IDXGIFactory   IDXGISwapChain   IDXGIAdapter
DXGI_SWAP_CHAIN   DXGI_FORMAT   SwapChain   SwapEffect
```

All **zero**. Also tried FNV-1a(default-seed `0x811C9DC5` + prime `0x01000193`) over the same names: zero LE-dword matches anywhere in the binary.

But **D3DCompile is in** AND `IMM32.dll` + layered-window APIs are in. So either:

1. **Hashed resolver with per-call-site seed.** F11 already established that Potassium's PEB-walker and GetProcAddress-equivalent use per-call-site FNV seeds (not the universal `0x811C9DC5`). A d3d11.dll / D3D11CreateDevice resolve would never show on a default-seed scan. This is the most likely path and is architecturally consistent with everything F10/F11 established.
2. **Delay-load with the DLL name string XOR'd by a different key.** Some of Potassium's `.rdata` strings don't XOR-0xC4 clean — F193 showed the stack-string XOR-0xC4 hypothesis is wrong. If DLL names use their own key, a 0xC4 sweep misses them.
3. **Pre-compiled shader blob + static d3dcompiler.lib stub.** `D3DCompile` could be linked but never *actually called* at runtime, with the real pipeline built from a pre-compiled FXC blob. This still needs a D3D11 device from somewhere — so does not explain away the missing d3d11.dll.

Hypothesis (1) is strongest. **F181 does not close this** — the hashed-resolver call sites specific to d3d11/dxgi are a separate walk (recommend sibling fork `F182 — D3D11 hashed-resolver call sites` to disambiguate).

## 8. `Present` hook — explicitly NOT present

Scanned plaintext AND XOR-0xC4 for:

```
Present   IDXGISwapChain::Present   kiero   MinHook   detour   Detour
```

All **zero**. Combined with:
- ZERO host-module-hook markers (`RobloxPlayerBeta`, `GameShell`, `IDirect3DDevice9`)
- OWN WNDCLASS/HWND imports (§5)
- NO `UpdateLayeredWindow` (§5.2) — so hardware-blit path, not software

Verdict: Potassium **creates its own topmost layered HWND** and renders to it independently, at its own frame cadence. No host `IDXGISwapChain::Present` hook. No `kiero`-style VTable hook. No MinHook/Detours trampoline scaffolding.

This has practical consequences for the CorvusExec-copy clone:

- Overlay posture decision is independent of Roblox's render pipeline.
- No need to defeat Hyperion's VTable-hook detectors on Roblox's `IDXGISwapChain`.
- Display approach survives any host-side renderer change (D3D11 → D3D12, Vulkan on ARM, etc.).
- Trade-off: can't hide inside host frames; every drawn pixel is on OUR topmost HWND and visible to any screen-capture-based detection.
  - MEMORY: Potassium ships screenshot-evasion (owner-licensed install, per `corvus_external/` scope). That is what defends the overlay HWND from capture, not render-pipeline integration.

## 9. ImGui payload at VA `0x180470E00`

F23/F30 identified a blob at this VA. First-byte XOR-0xC4 decode:

```
raw byte at 0x470000 = 0xC1
0xC1 ^ 0xC4 = 0x05  (non-printable)
```

Not ASCII under the 0xC4 scheme. The payload is either (a) a second-stage packed structure, (b) pre-compiled HLSL shader bytecode, (c) the ProggyClean compressed font data (stb_compress format — starts with `0xB8` magic in Dear ImGui's `binary_to_compressed_c.cpp`; XOR-0xC4 of 0xB8 = 0x7C which is also not plaintext match), or (d) a different XOR key. Full structural walk is F23 scope and F181 does not re-open it.

ProggyClean `.ttf` name hit at raw `0x47D9E8` sits **0xDBE8 (56,296 bytes)** past the blob base — consistent with Dear ImGui's compressed-TTF layout where the ASCII font-name string follows the compressed bytestream in `imgui_draw.cpp`'s `GetDefaultCompressedFontDataTTFBase85()`.

## 10. Implications for Potassium-copy pivot (`Plans/2026-11-29-potassium-copy-pivot.md`)

Not inside F181 scope to rewrite the plan; recording what F181 has settled vs left open:

**Settled by F181:**
- Overlay UI = own layered Win32 HWND (not a host `Present` hook). Plan §2 does not need a "defeat Present-hook detector" row.
- ImGui *is* in Potassium's attack surface. If the posture-match goal is "look like Potassium", the clone needs ImGui linked in and shadowed by the same stripped debug-string config.
- D3DCompile import visibility means a pure headless clone still imports D3DCompile to match, or hash-resolves it along with the rest.

**Still open (not F181):**
- Hashed d3d11/dxgi resolver call sites (recommend `F182`).
- Second XOR key for strings (HLSL source, DLL names). F193 killed one hypothesis; the right key still unidentified.
- Screen-capture evasion mechanism in `corvus_external/` orthogonal to F181.

## 11. Byte-cite index (quick lookup)

| What | Raw offset | Section | VA |
|---|---|---|---|
| `##Tooltip_Hidden` ImGui widget ID | `0x00435500` | .rdata | `0x180436300` |
| `###` triple-hash override prefix | `0x00435534` | .rdata | `0x180436334` |
| `ProggyClean.ttf` default font name | `0x0047D9E8` | .rdata | `0x18047E7E8` |
| `Begin` ImGui assert fn name | `0x004DC77C` | .rdata | `0x1804DD57C` |
| `SetLayeredWindowAttributes` (XOR-C4) | `0x004DA0D0` | .rdata | `0x1804DAED0` |
| `ShowWindow` (XOR-C4) | `0x004DA172` | .rdata | `0x1804DAF72` |
| `RegisterClassExW` (XOR-C4) | `0x004DA192` | .rdata | `0x1804DAF92` |
| `CreateWindowExW` (XOR-C4) | `0x004DA1CA` | .rdata | `0x1804DAFCA` |
| `DefWindowProcW` (XOR-C4) | `0x004DA288` | .rdata | `0x1804DB088` |
| `IMM32.dll` (XOR-C4) | `0x004DB8F4` | .rdata | `0x1804DC6F4` |
| `GDI32.dll` (XOR-C4) | `0x004DA3A4` | .rdata | `0x1804DB1A4` |
| `D3DCompile` (XOR-C4) | `0x004DB900` | .rdata | `0x1804DC700` |
| `D3DCOMPILER_47.dll` (XOR-C4) | `0x004DB90C` | .rdata | `0x1804DC70C` |
| ImGui payload blob base | `0x00470000` | .rdata | `0x180470E00` |
| `overlay` XOR-C4 string (context TBD) | `0x003FD50B` | .rdata | `0x1803FE30B` |

## 12. Falsification tests (so later forks can break F181 claims cheaply)

1. If any fork finds `d3d11.dll` as a plaintext or XOR-0xC4 or FNV-1a hashed-constant literal in Potassium.dll — §7 hypothesis (1) becomes wrong; backend is static-linked DX11 and this doc is out of date.
2. If any fork finds an `IDXGISwapChain::Present` trampoline write in Potassium's `.text` — §8 is wrong, rebuild as host-Present hook.
3. If the ImGui payload blob at VA `0x180470E00` decodes cleanly under a non-0xC4 XOR key to compressed-TTF-stb magic byte `0xB8` at offset 0 — §9 option (c) confirmed; the blob IS the ProggyClean compressed font.
4. If `_beginthreadex` + overlay wndproc thread entry resolves to a single procedure with calls to `CreateWindowExW`, `D3DCompile`, and `GetDeviceCaps` in dominance order — the whole backend is a single-threaded standalone overlay, matching the F11 single-worker-thread DllMain pattern.

---

End F181. One-shot complete. Stopping.
