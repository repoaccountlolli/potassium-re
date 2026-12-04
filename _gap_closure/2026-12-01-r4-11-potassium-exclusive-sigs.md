# R4-11: Potassium-exclusive top-level sUNC signatures

Date: 2026-12-01. Scope: signatures + namespace dumps from the embedded Luau type declarations in Potassium.exe. Tool: pefile 2024.8.26 + python `-I` (no uploads, nothing executed from the target).

## 0. Provenance and byte cites

- Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`
- SHA256: `F598BB944F5B83171DDDD29E2633C1BE0E37C9E9B1AE7D22D41D4843897259D1` (matches R3-11 `f598bb94`)
- Size: 28,502,528 bytes (matches)
- ImageBase `0x140000000`, SizeOfImage `0x1b35000`
- Sections (pefile): `.text` RVA `0x1000` vsz `0xe9f2c7`; `.rdata` RVA `0xea1000` vsz `0xb8c2c0` raw `0xe9f800`; `.data` `0x1a2e000`; `.pdata` `0x1a3a000`; `.rsrc` `0x1b0c000`; `.reloc` `0x1b28000`
- Declaration block sits in `.rdata`. R3-11 range `0x14a02c1..0x156cd0f` is inside `.rdata`. The Instance/Ray/etc. Roblox type block starts at `0x14f7c60` (`declare Enum:`), and the executor-side blocks run to the end of the range.
- Every RVA below is the file offset of the literal `declare` text read from raw bytes via `rva - .rdata.VirtualAddress + .rdata.PointerToRawData`.

Caveat on what this is: these are Monaco/Luau **type declarations** shipped in `.rdata`. They are the executor's published API surface, not its implementation. Signatures here are what the declaration says. Nothing in this doc is verified against the handler code (no disasm of the implementing functions was done in this round).

## 1. Full inventory: 151 top-level `declare function` lines

Byte-cited by RVA of the `declare` token. 151 total in `0x14a02c1..0x156cd0f`.

### 1a. Roblox Luau base globals (not sUNC, included for completeness; 20 lines)

```
0x14a02c1 declare function warn<T...>(...: T...)
0x14a0311 declare function spawn(callback: (dt: number, gt: number) -> ())
0x14fadc9 declare function wait(delay: number?): (number, number)
0x14fae26 declare function Wait(delay: number?): (number, number)
0x14fae86 declare function delay(delay: number?, callback: (dt: number, gt: number) -> ())
0x14faefd declare function Delay(delay: number?, callback: (dt: number, gt: number) -> ())
0x14faf51 declare function elapsedTime(): number
0x14faf9f declare function ElapsedTime(): number
0x14fafc9 declare function tick(): number
0x14fafea declare function time(): number
0x14fb019 declare function version(): string
0x14fb05f declare function Version(): string
0x14fb091 declare function printidentity(prefix: string?)
0x14fb0e5 declare function collectgarbage(mode: "count"): number
0x14fb152 declare function stats(): Stats
0x14fb1a6 declare function Stats(): Stats
0x1569066 declare function settings(): GlobalSettings
0x1569093 declare function UserSettings(): UserSettings
0x15690e4 declare function PluginManager(): PluginManager
0x1569153 declare function DebuggerManager(): DebuggerManager
```
The remaining 131 are the executor-side set in §1b and §1c.

### 1b. Executor-side top-level functions (131 lines)

```
0x156aeff create_comm_channel(): (number, BindableEvent)
0x156af3f get_comm_channel(id: number): BindableEvent
0x156af7c getactors(): { Actor }
0x156afa4 getactorthreads(): { any }
0x156afd0 getdeletedactors(): { Actor }
0x156afff is_parallel(): boolean
0x156b027 run_on_actor(actor: Actor, script: string, ...: any): ()
0x156b071 run_on_thread(thread: thread, script: string, ...: any): ()
0x156b0bf getfunctionhash(func: Function): string
0x156b0f8 hookfunction(target: Function, hook: Function): Function
0x156b142 iscclosure(func: Function): boolean
0x156b177 isexecutorclosure(func: Function): boolean
0x156b1b3 isfunctionhooked(target: Function): boolean
0x156b1f0 islclosure(func: Function): boolean
0x156b225 isnewcclosure(func: Function): boolean
0x156b25d isourthread(thread: thread): boolean
0x156b293 loadstring(source: string, chunkname: string?): (Function?, string?)
0x156b2e9 newcclosure(func: Function, name: string?): Function
0x156b32f newlclosure(func: Function, name: string?): Function
0x156b375 restorefunction(target: Function): Function
0x156b3b2 setstackhidden(func: Function | number, hidden: boolean): ()
0x156b401 rconsoleclear(): ()
0x156b426 rconsolecreate(): ()
0x156b44c rconsoledestroy(): ()
0x156b473 rconsoleerror(text: string): ()
0x156b4a4 rconsoleinfo(text: string): ()
0x156b4d4 rconsoleinput(): string
0x156b4fd rconsoleprint(text: string): ()
0x156b52e rconsolesettitle(title: string): ()
0x156b563 rconsolewarn(text: string): ()
0x156b594 filtergc(filterType: string, filterOptions: { [any]: any }, filterOne: boolean): { any } | any
0x156b604 getgc(includeTables: boolean?): { any }
0x156b63d getgenv(): { [any]: any }
0x156b668 getreg(): { [any]: any }
0x156b692 getrenv(): { [any]: any }
0x156b6bd getsenv(script: Script): { [any]: any }?
0x156b6f7 gettenv(thread: thread?): { [any]: any }
0x156b732 appendfile(file: string, contents: string): ()
0x156b772 delfile(file: string): ()
0x156b79d delfolder(path: string): ()
0x156b7ca dofile(file: string): ()
0x156b7f4 isfile(path: string): boolean
0x156b823 isfolder(path: string): boolean
0x156b854 listfiles(path: string): { string }
0x156b889 loadfile(file: string, chunkname: string?): (Function?, string?)
0x156b8db makefolder(path: string): ()
0x156b909 readfile(file: string): string
0x156b939 writefile(file: string, contents: string): ()
0x156b979 isrbxactive(): boolean
0x156b9a1 keypress(keycode: number): ()
0x156b9d0 keyrelease(keycode: number): ()
0x156ba01 keytap(keycode: number): ()
0x156ba2e mouse1click(): ()
0x156ba51 mouse1press(): ()
0x156ba74 mouse1release(): ()
0x156ba99 mouse2click(): ()
0x156babc mouse2press(): ()
0x156badf mouse2release(): ()
0x156bb04 mousemoveabs(x: number, y: number): ()
0x156bb3c mousemoverel(x: number, y: number): ()
0x156bb74 mousescroll(scroll: number): ()
```

### 1c. Continuation (RVAs 0x156bba6 to 0x156cd0f)

```
0x156bba6 fireclickdetector(clickdetector: ClickDetector, distance: number?, signal: string?): ()
0x156bc0f fireproximityprompt(proximityprompt: ProximityPrompt): ()
0x156bc5a firetouchinterest(source: Instance, target: Instance, touch: boolean): ()
0x156bcb5 getcallbackvalue(instance: Instance, property: string): Function?
0x156bd08 getcustomasset(filepath: string): string
0x156bd42 gethui(): Instance
0x156bd66 getinstances(): { Instance }
0x156bd94 getnilinstances(): { Instance }
0x156bdc5 getrendersteppedlist(): { Function }
0x156bdfc getnamecallmethod(): string?
0x156be2a getrawmetatable(object: any): { [any]: any }?
0x156be69 hookmetamethod(object: Instance | { [any]: any } | any, method: string, hook: Function): Function?
0x156bedd isreadonly(t: { [any]: any }): boolean
0x156bf15 makereadonly(t: { [any]: any }): ()
0x156bf4a makewritable(t: { [any]: any }): ()
0x156bf7f setnamecallmethod(method: string): ()
0x156bfb6 setrawmetatable(object: any, meta: { [any]: any }): any
0x156bfff setreadonly(t: { [any]: any }, readonly: boolean): ()
0x156c047 clearteleportqueue(): ()
0x156c071 getfflag(fflag: string): string
0x156c0a2 getfflagtype(fflag: string): string
0x156c0d7 getfpscap(): number
0x156c0fc gethwid(): string
0x156c11f getobjects(asset: string): { Instance }
0x156c158 httpget(url: string): string
0x156c186 identifyexecutor(): (string, string)
0x156c1bc messagebox(text: string, caption: string, flags: number): number
0x156c20e queueonteleport(code: string): ()
0x156c241 request(options: HttpRequest): HttpResponse
0x156c27e saveinstance(object: Instance?, options: { [any]: any }?): ()
0x156c2cd setclipboard(text: string): ()
0x156c2fd setfflag(fflag: string, value: any): ()
0x156c336 setfpscap(cap: number): ()
0x156c362 setrbxclipboard(text: string): ()
0x156c396 getbspval(instance: Instance, property: string, base64: boolean): string
0x156c3f0 gethiddenproperties(instance: Instance): { [string]: any }
0x156c43c gethiddenproperty(instance: Instance, propertyname: string): (any, boolean)
0x156c499 getpcd(trianglemeshpart: Instance): (string, string)
0x156c4df getproperties(instance: Instance): { [string]: any }
0x156c525 getproximitypromptduration(proximityprompt: ProximityPrompt): number
0x156c57b getsimulationradius(): number
0x156c5aa isnetworkowner(instance: Instance): boolean
0x156c5e7 isscriptable(instance: Instance, property: string): boolean
0x156c634 sethiddenproperty(instance: Instance, property: string, value: any): boolean
0x156c692 setproximitypromptduration(proximityprompt: ProximityPrompt, duration: number): ()
0x156c6f6 setscriptable(instance: Instance, property: string, scriptable: boolean): ()
0x156c754 setsimulationradius(simulationradius: number): ()
0x156c798 decompile(target: Function | LuaSourceContainer | string): string
0x156c7eb dumpbytecode(target: Function): string
0x156c823 getcallingscript(): BaseScript?
0x156c854 getloadedmodules(): { ModuleScript }
0x156c88a getrunningscripts(): { BaseScript }
0x156c8bf getscriptbytecode(script: BaseScript): string
0x156c8fe getscriptclosure(script: BaseScript): Function
0x156c93e getscriptfromthread(thread: thread): BaseScript?
0x156c980 getscripthash(script: BaseScript): string
0x156c9bb getscripts(): { BaseScript }
0x156c9e9 getscriptthread(script: BaseScript): thread?
0x156ca27 getthreadidentity(): number
0x156ca54 setthreadidentity(identity: number): ()
0x156ca8e cansignalreplicate(signal: RBXScriptSignal): boolean
0x156cad4 firesignal(signal: RBXScriptSignal, ...: any): ()
0x156cb17 getconnection(signal: RBXScriptSignal, index: number): Connection
0x156cb6a getconnections(signal: RBXScriptSignal): { Connection }
0x156cbb3 getsignalarguments(signal: RBXScriptSignal): { string }
0x156cbfc getsignalargumentsinfo(signal: RBXScriptSignal): { ArgumentInfo }
0x156cc4f getsignalwhitelist(): { SignalWhitelistInfo }
0x156cc8e replicatesignal(signal: RBXScriptSignal, ...: any): ()
0x156ccd7 cloneref(instance: Instance): Instance
0x156cd0f compareinstances(a: Instance, b: Instance): boolean
```

Count check: 1b + 1c = 131 executor-side lines; with §1a (20) that is 151 total, matching the regex count of 151 `declare function` tokens.

## 2. Standard sUNC comparison: NOT verified

I could not establish the 97-function standard list from a verified source this session.

- Source tried: `https://docs.sunc.io/` (redirect from `docs.sunc.su`). A WebFetch summary returned 79 names across 12 headings. That is short of the 97 R3-11 cites, and it omits whole families that sUNC covers (rconsole*, keypress/mouse*, etc.).
- Case mismatch: fetched list has `Filtergc`; binary declares `filtergc` (RVA `0x156b594`).
- The fetched list also names `checkcaller`, `clonefunction`, `base64encode`, `base64decode`, `lz4compress`, `lz4decompress`, `cleardrawcache`, `getrenderproperty`, `isrenderobj`, `setrenderproperty` as standard. None of these appears as a top-level `declare function` in this binary. Base64/lz4 live under `crypt.*` (§3.1), and the render/draw family is absent, so these are candidates for "standard but missing from the declared surface" if the list is right.

Result: I cannot reproduce R3-11's 83-standard / 29-exclusive split. The table below is a superset, not the verified 29.

### 2a. Top-level names not in the fetched standard list (93 lines)

Roblox base globals (20, from §1a) are excluded as non-sUNC. Remaining 73 executor-side names not in the fetched list:

```
create_comm_channel  get_comm_channel  getactors  getactorthreads  getdeletedactors
is_parallel  run_on_actor  run_on_thread  isfunctionhooked  isnewcclosure
isourthread  newlclosure  setstackhidden  rconsoleclear  rconsolecreate
rconsoledestroy  rconsoleerror  rconsoleinfo  rconsoleinput  rconsoleprint
rconsolesettitle  rconsolewarn  filtergc  gettenv  dofile  isrbxactive
keypress  keyrelease  keytap  mouse1click  mouse1press  mouse1release
mouse2click  mouse2press  mouse2release  mousemoveabs  mousemoverel
mousescroll  getrendersteppedlist  makereadonly  makewritable  setnamecallmethod
clearteleportqueue  getfflag  getfflagtype  getfpscap  gethwid  getobjects
httpget  messagebox  queueonteleport  saveinstance  setclipboard  setfflag
setfpscap  setrbxclipboard  getbspval  gethiddenproperties  getpcd  getproperties
getproximitypromptduration  getsimulationradius  isnetworkowner
setproximitypromptduration  setsimulationradius  decompile  dumpbytecode
getscriptthread  cansignalreplicate  getconnection  getsignalarguments
getsignalargumentsinfo  getsignalwhitelist
```

Caveat: this list is only as good as the fetched standard list. Several names here are commonly standard sUNC (e.g. `rconsole*`, `mouse1*`, `keypress`, `getpcd`, `getproperties`). Treat them as "unconfirmed", not "exclusive".

## 3. Namespace dumps (byte-cited, from `.rdata`)

### 3.1 `crypt` (RVA `0x1569dc3`)

```
declare crypt: {
	base64decode: (data: string) -> string,
	base64encode: (data: string) -> string,
	decrypt: (data: string, key: string, iv: string, mode: string) -> string,
	encrypt: (data: string, key: string, iv: string?, mode: string?) -> (string, string),
	generatebytes: (amount: number) -> string,
	generatekey: (keylength: number?) -> string,
	hash: (data: string, algorithm: string) -> string,
	hmac: (key: string, data: string, algorithm: string) -> string,
	lz4compress: (data: string) -> string,
	lz4decompress: (data: string, originallength: number) -> string,
	random: (amount: number) -> string,
}
```
11 members. Note `crypt.lz4compress` / `crypt.lz4decompress` / `crypt.base64*` are namespaced here, not top-level.

### 3.2 `cache` (RVA `0x156a029`)

```
declare cache: {
	invalidate: (instance: Instance) -> (),
	iscached: (instance: Instance) -> boolean,
	replace: (target: Instance, replacement: Instance) -> (),
}
```
3 members.

### 3.3 `debug` (RVA `0x156a0cd`)

Potassium's `debug` namespace is a superset of the upstream Luau `debug` library. Full body:

```
declare debug: {
	traceback: (message: string?, level: number?) -> string,
	info: (...any) -> ...any,
	profilebegin: (label: string) -> (),
	profileend: () -> (),
	setmemorycategory: (tag: string) -> (),
	resetmemorycategory: () -> (),
	getcallstack: (offset: number) -> { any },
	getconstant: (func: Function | number, index: number) -> any,
	getconstants: (func: Function | number) -> { any },
	getinfo: (func: Function | number, what: string?) -> { [string]: any },
	getproto: (func: Function | number, index: number, active: boolean?) -> Function | { Function },
	getprotos: (func: Function | number) -> { Function },
	getregistry: () -> { [any]: any },
	getsafeenv: (object: Function | { [any]: any } | thread) -> any,
	getstack: (level: number, index: number?) -> any,
	getupvalue: (func: Function | number, index: number) -> any,
	getupvalues: (func: Function | number) -> { any },
	isvalidlevel: (level: number) -> boolean,
	setconstant: (func: Function | number, index: number, replacement: any) -> (),
	setinfo: (func: Function, info: { [string]: any }) -> (),
	setname: (func: Function | number, name: string) -> (),
	setsafeenv: (object: Function | { [any]: any } | thread | boolean, safe: boolean?) -> (),
	setstack: (level: number, index: number, replacement: any) -> (),
	setupvalue: (func: Function | number, index: number, replacement: any) -> (),
}
```
26 members. Exclusive-looking vs upstream: `getcallstack`, `getregistry`, `getsafeenv`, `isvalidlevel`, `setinfo`, `setname`, `setsafeenv`, `setmemorycategory`, `resetmemorycategory`, `profilebegin`, `profileend`. Upstream-ness not verified here.

### 3.4 `Drawing` (RVA `0x156a625`)

```
declare Drawing: {
	new: (("Line") -> DrawingLine)
		& (("Circle") -> DrawingCircle)
		& (("Square") -> DrawingSquare)
		& (("Text") -> DrawingText)
		& (("Image") -> DrawingImage)
		& (("Triangle") -> DrawingTriangle)
		& (("Quad") -> DrawingQuad)
		& (("Font") -> DrawingFont)
		& (("Shader") -> DrawingShader)
		& ((string) -> DrawingObject),
	Fonts: { UI: number, System: number, Plex: number, Monospace: number },
}
```

### 3.5 `DrawingImmediate` (RVA `0x156a7cb`)

```
declare DrawingImmediate: {
	GetPaint: (zIndex: number) -> PsmSignal,
	Line: (from: Vector2, to: Vector2, color: Color3, opacity: number, thickness: number) -> (),
	Circle: (center: Vector2, radius: number, color: Color3, opacity: number, num_sides: number, thickness: number) -> (),
	FilledCircle: (center: Vector2, radius: number, color: Color3, num_sides: number, opacity: number) -> (),
	Triangle: (point_a: Vector2, point_b: Vector2, point_c: Vector2, color: Color3, opacity: number, thickness: number) -> (),
	FilledTriangle: (point_a: Vector2, point_b: Vector2, point_c: Vector2, color: Color3, opacity: number) -> (),
	Rectangle: (top_left: Vector2, size: Vector2, color: Color3, opacity: number, rounding: number, thickness: number) -> (),
	FilledRectangle: (top_left: Vector2, size: Vector2, color: Color3, opacity: number, rounding: number) -> (),
	Quad: (point_a: Vector2, point_b: Vector2, point_c: Vector2, point_d: Vector2, color: Color3, opacity: number, thickness: number) -> (),
}
```
9 members. Immediate-mode: draws are per-frame calls, not persistent objects. `GetPaint(zIndex)` returns a `PsmSignal` (see §5).

### 3.6 `Regex` (RVA `0x156abb3`)

```
declare Regex: {
	new: (pattern: string) -> Regex,
	Escape: (contents: string) -> string,
}
```
Instance methods from the extern type (§5): `Match`, `MatchMany`, `Replace`.

### 3.7 `WebSocket` (RVA `0x156ac10`)

```
declare WebSocket: {
	connect: (url: string) -> WebSocket,
	new: (url: string) -> WebSocket,
}
```
Instance methods: `Send(message)`, `Close()`, fields `OnMessage`, `OnClose` (both `RBXScriptSignal`).

### 3.8 `oth` (RVA `0x156acc6`)

```
declare oth: {
	get_original_thread: () -> thread,
	get_root_callback: () -> Function,
	hook: (target: Function, hook: Function) -> (),
	is_hook_thread: () -> boolean,
	unhook: (target: Function) -> (),
}
```
5 members. Note `oth.hook` / `oth.unhook` exist alongside top-level `hookfunction` / `restorefunction`.

### 3.9 `raknet` (RVA `0x156ad94`)

```
declare raknet: {
	add_receive_hook: (callback: (packet: RakNetPacket) -> ()) -> (),
	add_send_hook: (callback: (packet: RakNetPacket) -> ()) -> (),
	remove_receive_hook: (callback: Function) -> (),
	remove_send_hook: (callback: Function) -> (),
	send: (packet: buffer | { any } | string, priority: number, reliability: number, orderingChannel: number) -> (),
}
```
5 members. Packet object: §5 `RakNetPacket`.

### 3.10 `PsmSignal` and `Signal` (RVA `0x156ac70`, `0x156ac9c`)

```
declare PsmSignal: { new: () -> PsmSignal }
declare Signal: { new: () -> PsmSignal }
```
Both `new` return `PsmSignal`. `Signal` is an alias of the same type in the declaration, not a distinct class.

### 3.11 `Instance` (executor-side RVA `0x15691e6`; Roblox stock RVA `0x1566169`)

Executor block (`0x15691e6`):
```
declare Instance: {
	new: (className: string, parent: Instance?) -> Instance,
}
```
Roblox stock block (`0x1566169`):
```
declare Instance: {
	new: ((className: string, parent: Instance?) -> Instance),
	fromExisting: ((existingInstance: Instance) -> Instance),
}
```
Two `declare Instance` blocks exist. The executor one has only `new`; stock adds `fromExisting`. Which one wins at load time is not verified.

Top-level Instance-adjacent functions (not in namespace): `cloneref`, `compareinstances`, `gethui`, `getinstances`, `getnilinstances`, `getcallbackvalue`, `getproperties`, `gethiddenproperties`, `gethiddenproperty`, `sethiddenproperty`, `isscriptable`, `setscriptable`, `getpcd`, `getbspval`, `getobjects`, `saveinstance`, `fireclickdetector`, `fireproximityprompt`, `firetouchinterest`, `getsimulationradius`, `setsimulationradius`, `isnetworkowner`, `getproximitypromptduration`, `setproximitypromptduration`.

## 4. Extern types (the `declare extern type ... with` blocks, read from the block at `0x15691e6`)

Shapes only:

- `DrawingObject`: `Visible`, `ZIndex`, `Transparency`, `Color`; methods `Destroy(self)`, `Remove(self)`
- `DrawingLine extends DrawingObject`: `From`, `To`, `Thickness`
- `DrawingCircle`: `Position`, `Radius`, `Thickness`, `Filled`, `NumSides`
- `DrawingSquare`: `Position`, `Size`, `Thickness`, `Filled`
- `DrawingText`: `Text`, `Size`, `Center`, `Outline`, `OutlineColor`, `Position`, `Font`, `TextBounds`
- `DrawingImage`: `Data`, `Size`, `Position`, `Rounding`
- `DrawingTriangle`: `PointA..C`, `Thickness`, `Filled`
- `DrawingQuad`: `PointA..D`, `Thickness`, `Filled`
- `DrawingFont`: `Data`
- `DrawingShader`: `Vertex`, `Pixel`, `Position`, `Size`; method `Create(self)`
- `Regex`: `Match(self, contents)`, `MatchMany(self, contents)`, `Replace(self, contents, replacement)`
- `WebSocket`: `OnMessage: RBXScriptSignal`, `OnClose: RBXScriptSignal`; `Send(self, message)`, `Close(self)`
- `PsmConnection`: `Disconnect(self)`
- `PsmSignal`: `Connect(self, callback)` -> `PsmConnection`; `Once(self, callback)` -> `PsmConnection`; `Wait(self)` -> `(...any)`; `Fire(self, ...)`
- `RakNetPacket`: `PacketId`, `Size`, `Priority`, `AsBuffer`, `AsArray`, `AsString`, `Reliability`, `OrderingChannel`; methods `SetData(self, data)`, `Block(self)`

Also in the same block: `type RegexMatch = { [any]: any }`, `type HttpRequest`, `type HttpResponse`, `type ArgumentInfo`, `type SignalWhitelistInfo = { Parent: string, Event: string }`.

## 5. Actor-model deep dive (signature-level only)

From §1b:

| RVA | Signature | Notes |
|---|---|---|
| `0x156aeff` | `create_comm_channel(): (number, BindableEvent)` | Returns an id and a BindableEvent. The R3-11 "???" is now `(number, BindableEvent)`. |
| `0x156af3f` | `get_comm_channel(id: number): BindableEvent` | Lookup by id. |
| `0x156af7c` | `getactors(): { Actor }` | |
| `0x156afa4` | `getactorthreads(): { any }` | Element type not narrowed (`any`). |
| `0x156afd0` | `getdeletedactors(): { Actor }` | |
| `0x156afff` | `is_parallel(): boolean` | Caller-context query. |
| `0x156b027` | `run_on_actor(actor: Actor, script: string, ...: any): ()` | Takes an Actor and a **script string**, varargs, no return. |
| `0x156b071` | `run_on_thread(thread: thread, script: string, ...: any): ()` | Thread-targeted sibling. |
| `0x156b25d` | `isourthread(thread: thread): boolean` | |

Answers, byte-cited where possible:
- `create_comm_channel` type: `(number, BindableEvent)` (RVA `0x156aeff`).
- `run_on_actor` takes `script: string` (not a function). Return is `()`. So it is source-string execution into an Actor, not closure dispatch.
- Cross-actor reach: **not verified**. The declarations do not state whether `run_on_actor` can cross actor boundaries, nor what `BindableEvent` payloads are allowed. Settling that needs the handler code, not this block.
- `getactors` / `getdeletedactors` return `Actor` arrays. The deleted-actors query exists as its own function (`0x156afd0`), so deleted actors are reachable by name.

## 6. Namespace summary (count, RVA)

| Namespace | RVA | Members |
|---|---|---|
| crypt | `0x1569dc3` | 11 |
| cache | `0x156a029` | 3 |
| debug | `0x156a0cd` | 26 |
| Drawing | `0x156a625` | new (overload), Fonts |
| DrawingImmediate | `0x156a7cb` | 9 |
| Regex | `0x156abb3` | 2 (+ instance methods) |
| WebSocket | `0x156ac10` | 2 (+ instance methods) |
| PsmSignal | `0x156ac70` | new |
| Signal | `0x156ac9c` | new (aliases PsmSignal) |
| oth | `0x156acc6` | 5 |
| raknet | `0x156ad94` | 5 |
| Instance (executor) | `0x15691e6` | 1 |

## 7. Comparison vs standard sUNC

Limited, because §2 could not verify the standard list.

- What is clearly outside the fetched standard list, and clearly present here: the actor family, the `rconsole*` family, the `mouse*`/`key*` input family, `getpcd`, `getproperties`, `dofile`, `gettenv`, the `getfflag*`/`setfflag` family, the `getsignal*` family, `oth`, `raknet`, `PsmSignal`, `Signal`, `DrawingImmediate`.
- What is in the fetched list but missing as top-level here: `checkcaller`, `clonefunction`, `base64encode`, `base64decode`, `lz4compress`, `lz4decompress`, `cleardrawcache`, `getrenderproperty`, `isrenderobj`, `setrenderproperty`. The base64/lz4 ones are present under `crypt.*`.
- Casing: `filtergc` (binary) vs `Filtergc` (fetched).

## 8. Gaps

- No implementation or handler code read. Every line above is the declared type, not the runtime behavior.
- No JSDoc or comment text found next to the executor declarations in the scanned block. Only Roblox base globals carry `@[deprecated]` markers.
- The 29-function Potassium-exclusive set from R3-11 is not reproduced. It needs the verified standard list as input.
- Next step to close it: pull the sUNC standard list from its source spec (not a summary), then rerun `classify.py` against `decls.txt` (scratchpad). The diff is then mechanical.
