# Extra3: frontend bundle codec (outer Potassium.exe)

Date: 2026-11-30. Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`, 28,502,528 B, SHA256 `f598bb944f5b8317...` (pefile + python, read-only, no REA).

## Verdict

- **Codec: raw Brotli (RFC 7932), no container.** Each asset body is one brotli stream starting at its body offset. 16 of 16 assets decode one-shot, `is_finished == True`. Magic checks on the decoded output pass for every asset (section 5).
- **Frontend framework: Vue 3.5.35 + Vite.** Not React, not Svelte. Evidence in section 6.
- **Blob 2 (0x0166B800, 0.14 MiB) is not decoded.** No descriptor points at it, no qword pointer targets it, brotli at its head fails. Open.

## 1. Layout, verified bytes

- Sections (pefile): `.rdata` VA `0x140EA1000` raw `0xE9F800`, size `0xB8C400`. Mapping for the asset region: `file = RVA - 0x1800`.
- Asset table = **16 descriptors, 32 B each, stride 0x20**, file `0x01486858..0x01486A58`. Descriptor = `{u64 name_VA, u64 name_len, u64 body_VA, u64 body_len}`. Verified by qword scan: each `name_VA` / `body_VA` resolves to a plaintext path or a body start under `file = RVA - 0x1800`.
- Name string and body are **adjacent** in the file: name at `body_file - name_len`, body immediately after it. Example: `/assets/codicon-ngg6Pgfi.ttf` name at `0x00EA1DF0` (28 B), body at `0x00EA1E0C`, len `0xD903` = 55555.
- Names and bodies interleave across `0x00EA1DF0..0x01486854`. That range is the blob 1 of Sweep D, 5.89 MiB.
- A Tauri-style `count + (path_len, path, data_len, data)` header is **not present**. The real structure is the 32-byte descriptor table above.

### First 64 B of each blob

Blob 1, file `0x00EA3800` (Sweep D start). This offset falls inside the codicon body (body starts `0x00EA1E0C`), so it is mid-stream, not a stream start:
```
00EA3800  D4 47 56 6D DF 33 EB FF 4D 3A CB 2D A7 25 B5 32  .GVm.3..M:.-.%.2
00EA3810  41 E6 BB 82 D9 F2 81 B9 D7 F0 0A 3F 0B 74 27 12  A..........?.t'.
00EA3820  56 DB 3A 12 75 8C 45 BA 0D 1D 9B 9F CE 2A 47 43  V.:.u.E......*GC
00EA3830  EF 42 60 01 41 53 8B D8 84 3C 4B 02 A8 6A 71 22  .B`.AS...<K..jq"
```

Blob 2, file `0x0166B800`:
```
0166B800  3C 14 A9 18 D4 30 E7 79 01 B6 ED 5F FC 95 BA 75  <....0.y..._...u
0166B810  10 25 62 77 2B 73 FB 79 C6 55 37 A5 76 5F 90 18  .%bw+s.y.U7.v_..
0166B820  0A 56 95 CE 57 53 F2 DD 5C E4 19 BA E4 B8 4A 8B  .V..WS..\.....J.
0166B830  25 F3 21 DD 88 86 E8 D2 85 5D 88 25 18 FF 71 85  %.!......].%..q.
```

## 2. Asset descriptors and decode result

Body head = first 4 B of each body. `decoded` = length of brotli one-shot output. `fin` = brotli `is_finished`.

| # | asset | body file off | comp B | head (4 B) | decoded B | fin | sha256[:12] |
|---|---|---|---|---|---|---|---|
| 1 | `/assets/codicon-ngg6Pgfi.ttf` | 0x00EA1E0C | 55555 | 5b 73 dc 51 | 121972 | True | 9d25513c8617 |
| 2 | `/assets/sirmeme-DUY5y68l.png` | 0x00EAF72B | 213324 | 5b eb 46 13 | 214764 | True | 01ee1847b27b |
| 3 | `/assets/index-4cA48_vg.css` | 0x00EE3891 | 38910 | 5b df 02 14 | 262880 | True | 3f962b053efc |
| 4 | `/assets/login-winter-BFGsRurw.svg` | 0x00EED0B0 | 32568 | 5b ce 39 62 | 145871 | True | 56e2ba7fbb90 |
| 5 | `/assets/webview-BXC5HnUp.js` | 0x00EF5003 | 1035 | 1b c8 0c 00 | 3273 | True | fbbdc392283c |
| 6 | `/assets/editor.worker-DyuDvpVp.js` | 0x00EF542F | 70097 | 5b 58 dc 53 | 253017 | True | 5fe9065fdde4 |
| 7 | `/assets/noto-color-emoji-CMrwBpqa.woff2` | 0x00F06627 | 1951379 | cb ff ff 09 | 1973156 | True | 2aa3dbd2b716 |
| 8 | `/index.html` | 0x010E2CC5 | 397 | 1b 8b 03 00 | 908 | True | 9b3cd54ac5c7 |
| 9 | `/assets/rubik-latin-400-DciEWReP.woff2` | 0x010E2E78 | 21589 | 1b 57 54 00 | 21592 | True | e859fc636ad5 |
| 10 | `/vite.svg` | 0x010E82D6 | 712 | 1b d8 05 00 | 1497 | True | 4a748afd4439 |
| 11 | `/assets/jetbrains-mono-latin-400-V6pRDFza.woff2` | 0x010E85CD | 21163 | 1b af 52 00 | 21168 | True | 14425ba9c695 |
| 12 | `/assets/login-bg-BHqJBpQS.jpg` | 0x010ED895 | 1111280 | 9b fb 7b 12 | 1211388 | True | b07306b7c497 |
| 13 | `/tauri.svg` | 0x011FCD8F | 1289 | 1b 2c 0a 00 | 2605 | True | 3f32698a9cb6 |
| 14 | `/assets/index-DB7bQb-0.js` | 0x011FD2B1 | 901211 | 9b e1 51 3c | 3953122 | True | a98d8087f4da |
| 15 | `/assets/login-halloween-DKJwyBeq.png` | 0x012D9330 | 1740358 | cb ff ff 09 | 1881683 | True | c1c3ca97b954 |
| 16 | `/assets/rubik-latin-450-italic-CBZkupeb.woff2` | 0x014821A3 | 18097 | 1b b3 46 00 | 18100 | True | 30f9b6f0e079 |

Total: 6178964 compressed B -> 10086996 decoded B. All 16 bodies lie in `0x00EA1DF0..0x01486854`.

Note on the first byte: 1B / 5B / 9B / CB are the first byte of a brotli stream (window bits plus meta-block header). For the seven small 1B-family assets, the three bytes after it match the meta-block length: decoded = field + 1 in 7/7 (index.html 907 -> 908, vite.svg 1496 -> 1497, tauri.svg 2604 -> 2605, webview js 3272 -> 3273, rubik-400 21591 -> 21592, jetbrains 21167 -> 21168, rubik-450-italic 18099 -> 18100). Not checked for the larger 5B/9B/CB assets.

## 3. Codec test results

Each row = one codec, tried on all 16 bodies (offset 0 unless noted).

| codec / variant | result |
|---|---|
| gzip magic `1F 8B 08` at body[0] | fail (no body starts with it) |
| zlib magic `78 9C` / `78 DA` / `78 01` at body[0] | fail |
| zlib wbits 15 / 31 / 47 (auto), raw deflate wbits -15, skipped 0/1/2/4 B | fail (only spurious 1-6 B outputs) |
| bzip2 `42 5A 68` | fail |
| lzma-alone / xz (`FD 37 7A 58 5A 00`) | fail |
| zstd magic `28 B5 2F FD` / legacy `25 B5 2F FD` | fail (`Unknown frame descriptor`) |
| zstd raw (no frame), first 2 assets | fail |
| lz4 frame `04 22 4D 18` | fail (`ERROR_frameType`) |
| lz4 block, no size | fail (corrupt input) |
| lz4 block, u32 LE size prefix (first 2 assets) | fail |
| snappy framed `FF 06 00 00 73 4E 61 50 70 59` | not tested (no snappy module; magic absent in all bodies) |
| XOR all 256 keys on first 8 B, scan for the 9 magics | fail (no hits) |
| stripped prefix N=1,4 for brotli (all 16) | fail (`brotli: decoder failed`); N=8,16 fail on 3 sampled assets. Prefix stripping is not needed: N=0 works |
| **brotli one-shot, skip 0** | **OK 16/16** (`is_finished` True) |
| Tauri count + length-prefix concat | not the format; real format is section 1 descriptor table |

Packages: brotli, lz4, zstandard installed via pip for this run. Python 3.12.10, pefile 2024.8.26.

## 4. Decoded content

Decompressed `index.html` (908 B, complete, the entry page):
```html
<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <link rel="icon" type="image/svg+xml" href="/vite.svg" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Potassium</title>

    <script>
      (function () {
        var theme = "system";
        try {
          theme = JSON.parse(localStorage.getItem("potassium.settings") || "{}").theme || "system";
        } catch (e) { }
        if (theme === "system") {
          theme = window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
        }
        document.documentElement.dataset.theme = theme;
      })();
    </script>
    <script type="module" crossorigin src="/assets/index-DB7bQb-0.js"></script>
    <link rel="stylesheet" crossorigin href="/assets/index-4cA48_vg.css">
  </head>

  <body>
    <div id="app"></div>
  </body>
</html>
```

Entry JS `/assets/index-DB7bQb-0.js`, decoded 3,953,122 B. First 4096 B, verbatim (minified):
```js
var Ahe=Object.defineProperty;var Phe=(s,e,t)=>e in s?Ahe(s,e,{enumerable:!0,configurable:!0,writable:!0,value:t}):s[e]=t;var Bn=(s,e,t)=>Phe(s,typeof e!="symbol"?e+"":e,t);(function(){const e=document.createElement("link").relList;if(e&&e.supports&&e.supports("modulepreload"))return;for(const n of document.querySelectorAll('link[rel="modulepreload"]'))i(n);new MutationObserver(n=>{for(const o of n)if(o.type==="childList")for(const r of o.addedNodes)r.tagName==="LINK"&&r.rel==="modulepreload"&&i(r)}).observe(document,{childList:!0,subtree:!0});function t(n){const o={};return n.integrity&&(o.integrity=n.integrity),n.referrerPolicy&&(o.referrerPolicy=n.referrerPolicy),n.crossOrigin==="use-credentials"?o.credentials="include":n.crossOrigin==="anonymous"?o.credentials="omit":o.credentials="same-origin",o}function i(n){if(n.ep)return;n.ep=!0;const o=t(n);fetch(n.href,o)}})();/**
* @vue/shared v3.5.35
* (c) 2018-present Yuxi (Evan) You and Vue contributors
* @license MIT
**/function $B(s){const e=Object.create(null);for(const t of s.split(","))e[t]=1;return t=>t in e}const Rn={},qv=[],sh=()=>{},eee=()=>!1,wM=s=>s.charCodeAt(0)===111&&s.charCodeAt(1)===110&&(s.charCodeAt(2)>122||s.charCodeAt(2)<97),CM=s=>s.startsWith("onUpdate:"),Gs=Object.assign,UB=(s,e)=>{const t=s.indexOf(e);t>-1&&s.splice(t,1)},Ohe=Object.prototype.hasOwnProperty,nn=(s,e)=>Ohe.call(s,e),Ft=Array.isArray,Kv=s=>HL(s)==="[object Map]",FC=s=>HL(s)==="[object Set]",JU=s=>HL(s)==="[object Date]",ti=s=>typeof s=="function",Xn=s=>typeof s=="string",hh=s=>typeof s=="symbol",cn=s=>s!==null&&typeof s=="object",tee=s=>(cn(s)||ti(s))&&ti(s.then)&&ti(s.catch),iee=Object.prototype.toString,HL=s=>iee.call(s),Fhe=s=>HL(s).slice(8,-1),nee=s=>HL(s)==="[object Object]",jB=s=>Xn(s)&&s!=="NaN"&&s[0]!=="-"&&""+parseInt(s,10)===s,yy=$B(",key,ref,ref_for,ref_key,onVnodeBeforeMount,onVnodeMounted,onVnodeBeforeUpdate,onVnodeUpdated,onVnodeBeforeUnmount,onVnodeUnmounted"),yM=s=>{const e=Object.create(null);return(t=>e[t]||(e[t]=s(t)))},Whe=/-\w/g,jr=yM(s=>s.replace(Whe,e=>e.slice(1).toUpperCase())),Bhe=/\B([A-Z])/g,Sp=yM(s=>s.replace(Bhe,"-$1").toLowerCase()),SM=yM(s=>s.charAt(0).toUpperCase()+s.slice(1)),DP=yM(s=>s?`on${SM(s)}`:""),jd=(s,e)=>!Object.is(s,e),cD=(s,...e)=>{for(let t=0;t<s.length;t++)s[t](...e)},see=(s,e,t,i=!1)=>{Object.defineProperty(s,e,{configurable:!0,enumerable:!1,writable:i,value:t})},xM=s=>{const e=parseFloat(s);return isNaN(e)?s:e},Hhe=s=>{const e=Xn(s)?Number(s):NaN;return isNaN(e)?s:e};let ej;const LM=()=>ej||(ej=typeof globalThis<"u"?globalThis:typeof self<"u"?self:typeof window<"u"?window:typeof global<"u"?global:{});function un(s){if(Ft(s)){const e={};for(let t=0;t<s.length;t++){const i=s[t],n=Xn(i)?Uhe(i):un(i);if(n)for(const o in n)e[o]=n[o]}return e}else if(Xn(s)||cn(s))return s}const Vhe=/;(?![^(]*\))/g,zhe=/:([^]+)/,$he=/\/\*[^]*?\*\//g;function Uhe(s){const e={};return s.replace($he,"").split(Vhe).forEach(t=>{if(t){const i=t.split(zhe);i.length>1&&(e[i[0].trim()]=i[1].trim())}}),e}function It(s){let e="";if(Xn(s))e=s;else if(Ft(s))for(let t=0;t<s.length;t++){const i=It(s[t]);i&&(e+=i+" ")}else if(cn(s))for(const t in s)s[t]&&(e+=t+" ");return e.trim()}const jhe="itemscope,allowfullscreen,formnovalidate,ismap,nomodule,novalidate,readonly",qhe=$B(jhe);function oee(s){return!!s||s===""}function Khe(s,e){if(s.length!==e.length)return!1;let t=!0;for(let i=0;t&&i<s.length;i++)t=ip(s[i],e[i]);return t}function ip(s,e){if(s===e)return!0;let t=JU(s),i=JU(e);if(t||i)return t&&i?s.getTime()===e.getTime():!1;if(t=hh(s),i=hh(e),t||i)return s===e;if(t=Ft(s),i=Ft(e),t||i)return t&&i?Khe(s,e):!1;if(t=cn(s),i=cn(e),t||i){if(!t||!i)return!1;const n=Object.keys(s).length,o=Object.keys(e).length;if(n!==o)return!1;for(const r in s){const a=s.hasOwnProperty(r),l=e.hasOwnProperty(r);if(a&&!l||!a&&l||!ip(s[r],e[r]))return!1}}return String(s)===String(e)}function qB(s,e){return s.findIndex(t=>ip(t,e))}const ree=s=>!!(s&&s.__v_isRef===!0),et=s=>Xn(s)?s:s==null?"":Ft(s)||cn(s)&&(s.toString===iee||!ti(s.toString))?ree(s)?et(s.value):JSON.stringify(s,aee,2):String(s),aee=(s,e)=>
```

Decoded files are in the scratchpad `codec\decoded\` folder, not in the project.

## 5. Magic check on decoded output

TTF `00 01 00 00`, WOFF2 `wOF2` (x4), PNG `89 50 4E 47` (x2), JPEG `FF D8 FF E0`, SVG `<svg` / `<?xml` (x3), HTML `<!doctype`, JS text (x3). All 16 match their extension.

## 6. Framework verdict

**Vue 3.5.35, built with Vite.** Evidence (counted in the decoded entry JS and CSS):
- Banner `@vue/runtime-core v3.5.35 (c) 2018-present Yuxi (Evan You)` present in the JS.
- `createApp` (2 hits), `__vue_app__` (2 hits), `data-v-app` mount attribute present.
- Scoped-style hashes: 691 `data-v-XXXXXXXX` in the CSS (29 unique), 46 in the JS.
- React markers: `react.element` 0, `react-dom` 0, `jsx(` 0. The 19 `useState` hits do not come with React markers, so React is ruled out.
- Vite: `index.html` loads the entry with `type=module crossorigin`; the modulepreload polyfill is at the top of the JS.
- Other: Monaco editor (572 hits on `monaco`, `editor.worker` asset present). Tauri IPC (`__TAURI__` / `__TAURI_INTERNALS__` / `invoke(`, 48 combined hits).

## 7. Blob 2 status

- File `0x0166B800..0x0168F800` (147,456 B). Entropy over the first 0x24000 B = 7.9988 (near uniform).
- Qword pointers into its VA range `0x14166B800..0x14168F800` in `.rdata`: **0**. No descriptor references it.
- Brotli one-shot from offset 0, 1, 4: fail. XOR-0xC4 on the head: no recognizable header.
- Not decoded. Candidates: an encrypted or XOR-C4-covered store (the DLL uses single-byte XOR 0xC4 on its metadata, master-index section 2.1), or a brotli stream that starts mid-blob with no pointer. Not verified which.

## 8. Corrections to earlier notes

- Sweep D section 3, `Codec of these blobs is not identified`, is superseded: blob 1 holds 16 brotli streams.
- `2026-11-30-gap-closure-sweep.md` line 179, `no zstd/brotli/gzip blob decompresses`, is refuted for the frontend bodies. Its candidate-A refutation for a Luau preamble still stands.
- The sweep D description of a 4-byte count plus length-prefixed entries is not the layout. The layout is the 32-byte descriptor table in section 1.

## 9. Not verified / limits

- The meta-block length check (section 2 note) covers 7 small assets only.
- Blob 2 is not decoded; its role is not identified.
- Snappy not tested (no module installed).
- The JS sample is minified; the framework verdict comes from markers, not a full module graph.

