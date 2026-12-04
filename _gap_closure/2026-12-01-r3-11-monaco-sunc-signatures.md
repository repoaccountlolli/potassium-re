# R3-11 sUNC signature extraction from outer Potassium.exe Monaco TS declarations

Date: 2026-12-01. Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`. Read-only, `python -I` + pefile. No uploads, no execution.

## 0. Target verification

- SHA256: `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1` (brief prefix `f598bb94`: MATCH)
- Size: 28,502,528 bytes (brief 28,502,528)
- ImageBase `0x140000000`. The brief VA range `0x14a02c1..0x1610905` is read as RVA: an absolute VA would sit below ImageBase. Both ends fall inside `.rdata` (VA `0xea1000`, raw `0xe9f800`).
- File offset = RVA - `0xea1000` + `0xe9f800`.
- TS span scanned: first `declare ` at RVA `0x14a00df` (file `0x149e8df`) to RVA `0x1620000`. 27,181 text lines.
- Last executor declaration: line 19707, RVA `0x156cd0f`, inside the brief upper bound `0x1610905`. Section 2 flags each entry.

## 1. Declaration census

- Top-level `declare function`: 168 total = 131 executor (lines 19565..19707) + 37 Roblox/Luau base.
- `declare Name: {...}` tables: 68 total = 12 executor (lines 19320..19563) + 56 base.
- `declare extern type ... with ... end` class surfaces: 2173 total = 15 executor (lines 19349..19462) + 2158 base.
- `type X = ...` aliases in executor block: 8.
- Ignored non-declaration hits: `declare = function(self, names)` (line 20940) and `declare = {` (line 21917) are Luau sandbox source. Line 19708 onward is Potassium product strings (download URLs, `Potassium.dll`, `autoexec`, `scripts`).
- Raw `declare function` occurrences in TS span: 174. Line-anchored top-level parse: 168. Brief quoted 173.

## 2. Executor top-level functions (full list)

Class: `std-L` = in CorvusExec UNC ledger, `std-B` = in brief standard list, `pot-only` = in neither. `dup` = the same name is also declared in base at the listed lines. `in-brief` = RVA inside `0x14a02c1..0x1610905`.

| # | name | signature (verbatim) | line | RVA | in-brief | class | dup |
|---|---|---|---|---|---|---|---|
| 1 | `create_comm_channel` | `create_comm_channel(): (number, BindableEvent)` | 19565 | `0x156aeff` | yes | pot-only | - |
| 2 | `get_comm_channel` | `get_comm_channel(id: number): BindableEvent` | 19566 | `0x156af3f` | yes | pot-only | - |
| 3 | `getactors` | `getactors(): { Actor }` | 19567 | `0x156af7c` | yes | pot-only | - |
| 4 | `getactorthreads` | `getactorthreads(): { any }` | 19568 | `0x156afa4` | yes | pot-only | - |
| 5 | `getdeletedactors` | `getdeletedactors(): { Actor }` | 19569 | `0x156afd0` | yes | pot-only | - |
| 6 | `is_parallel` | `is_parallel(): boolean` | 19570 | `0x156afff` | yes | pot-only | - |
| 7 | `run_on_actor` | `run_on_actor(actor: Actor, script: string, ...: any): ()` | 19571 | `0x156b027` | yes | pot-only | - |
| 8 | `run_on_thread` | `run_on_thread(thread: thread, script: string, ...: any): ()` | 19572 | `0x156b071` | yes | pot-only | - |
| 9 | `getfunctionhash` | `getfunctionhash(func: Function): string` | 19574 | `0x156b0bf` | yes | std-L | - |
| 10 | `hookfunction` | `hookfunction(target: Function, hook: Function): Function` | 19575 | `0x156b0f8` | yes | std-L+B | - |
| 11 | `iscclosure` | `iscclosure(func: Function): boolean` | 19576 | `0x156b142` | yes | std-L | - |
| 12 | `isexecutorclosure` | `isexecutorclosure(func: Function): boolean` | 19577 | `0x156b177` | yes | std-L+B | - |
| 13 | `isfunctionhooked` | `isfunctionhooked(target: Function): boolean` | 19578 | `0x156b1b3` | yes | pot-only | - |
| 14 | `islclosure` | `islclosure(func: Function): boolean` | 19579 | `0x156b1f0` | yes | std-L | - |
| 15 | `isnewcclosure` | `isnewcclosure(func: Function): boolean` | 19580 | `0x156b225` | yes | pot-only | - |
| 16 | `isourthread` | `isourthread(thread: thread): boolean` | 19581 | `0x156b25d` | yes | pot-only | - |
| 17 | `loadstring` | `loadstring(source: string, chunkname: string?): (Function?, string?)` | 19582 | `0x156b293` | yes | std-L+B | 26594 |
| 18 | `newcclosure` | `newcclosure(func: Function, name: string?): Function` | 19583 | `0x156b2e9` | yes | std-L+B | - |
| 19 | `newlclosure` | `newlclosure(func: Function, name: string?): Function` | 19584 | `0x156b32f` | yes | std-L | - |
| 20 | `restorefunction` | `restorefunction(target: Function): Function` | 19585 | `0x156b375` | yes | std-L+B | - |
| 21 | `setstackhidden` | `setstackhidden(func: Function | number, hidden: boolean): ()` | 19586 | `0x156b3b2` | yes | pot-only | - |
| 22 | `rconsoleclear` | `rconsoleclear(): ()` | 19588 | `0x156b401` | yes | std-L+B | - |
| 23 | `rconsolecreate` | `rconsolecreate(): ()` | 19589 | `0x156b426` | yes | std-L+B | - |
| 24 | `rconsoledestroy` | `rconsoledestroy(): ()` | 19590 | `0x156b44c` | yes | std-L+B | - |
| 25 | `rconsoleerror` | `rconsoleerror(text: string): ()` | 19591 | `0x156b473` | yes | std-L | - |
| 26 | `rconsoleinfo` | `rconsoleinfo(text: string): ()` | 19592 | `0x156b4a4` | yes | std-L | - |
| 27 | `rconsoleinput` | `rconsoleinput(): string` | 19593 | `0x156b4d4` | yes | std-L+B | - |
| 28 | `rconsoleprint` | `rconsoleprint(text: string): ()` | 19594 | `0x156b4fd` | yes | std-L+B | - |
| 29 | `rconsolesettitle` | `rconsolesettitle(title: string): ()` | 19595 | `0x156b52e` | yes | std-L+B | - |
| 30 | `rconsolewarn` | `rconsolewarn(text: string): ()` | 19596 | `0x156b563` | yes | std-L+B | - |
| 31 | `filtergc` | `filtergc(filterType: string, filterOptions: { [any]: any }, filterOne: boolean): { any } | any` | 19598 | `0x156b594` | yes | std-L | - |
| 32 | `getgc` | `getgc(includeTables: boolean?): { any }` | 19599 | `0x156b604` | yes | std-L+B | - |
| 33 | `getgenv` | `getgenv(): { [any]: any }` | 19600 | `0x156b63d` | yes | std-L+B | - |
| 34 | `getreg` | `getreg(): { [any]: any }` | 19601 | `0x156b668` | yes | std-L+B | - |
| 35 | `getrenv` | `getrenv(): { [any]: any }` | 19602 | `0x156b692` | yes | std-L+B | - |
| 36 | `getsenv` | `getsenv(script: Script): { [any]: any }?` | 19603 | `0x156b6bd` | yes | std-L+B | - |
| 37 | `gettenv` | `gettenv(thread: thread?): { [any]: any }` | 19604 | `0x156b6f7` | yes | pot-only | - |
| 38 | `appendfile` | `appendfile(file: string, contents: string): ()` | 19606 | `0x156b732` | yes | std-L | - |
| 39 | `delfile` | `delfile(file: string): ()` | 19607 | `0x156b772` | yes | std-L+B | - |
| 40 | `delfolder` | `delfolder(path: string): ()` | 19608 | `0x156b79d` | yes | std-L+B | - |
| 41 | `dofile` | `dofile(file: string): ()` | 19609 | `0x156b7ca` | yes | std-L | - |
| 42 | `isfile` | `isfile(path: string): boolean` | 19610 | `0x156b7f4` | yes | std-L+B | - |
| 43 | `isfolder` | `isfolder(path: string): boolean` | 19611 | `0x156b823` | yes | std-L | - |
| 44 | `listfiles` | `listfiles(path: string): { string }` | 19612 | `0x156b854` | yes | std-L+B | - |
| 45 | `loadfile` | `loadfile(file: string, chunkname: string?): (Function?, string?)` | 19613 | `0x156b889` | yes | std-L | - |
| 46 | `makefolder` | `makefolder(path: string): ()` | 19614 | `0x156b8db` | yes | std-L+B | - |
| 47 | `readfile` | `readfile(file: string): string` | 19615 | `0x156b909` | yes | std-L+B | - |
| 48 | `writefile` | `writefile(file: string, contents: string): ()` | 19616 | `0x156b939` | yes | std-L+B | - |
| 49 | `isrbxactive` | `isrbxactive(): boolean` | 19618 | `0x156b979` | yes | std-L | - |
| 50 | `keypress` | `keypress(keycode: number): ()` | 19619 | `0x156b9a1` | yes | std-L+B | - |
| 51 | `keyrelease` | `keyrelease(keycode: number): ()` | 19620 | `0x156b9d0` | yes | std-L+B | - |
| 52 | `keytap` | `keytap(keycode: number): ()` | 19621 | `0x156ba01` | yes | pot-only | - |
| 53 | `mouse1click` | `mouse1click(): ()` | 19622 | `0x156ba2e` | yes | std-L+B | - |
| 54 | `mouse1press` | `mouse1press(): ()` | 19623 | `0x156ba51` | yes | std-L | - |
| 55 | `mouse1release` | `mouse1release(): ()` | 19624 | `0x156ba74` | yes | std-L | - |
| 56 | `mouse2click` | `mouse2click(): ()` | 19625 | `0x156ba99` | yes | std-L+B | - |
| 57 | `mouse2press` | `mouse2press(): ()` | 19626 | `0x156babc` | yes | std-L | - |
| 58 | `mouse2release` | `mouse2release(): ()` | 19627 | `0x156badf` | yes | std-L | - |
| 59 | `mousemoveabs` | `mousemoveabs(x: number, y: number): ()` | 19628 | `0x156bb04` | yes | std-L+B | - |
| 60 | `mousemoverel` | `mousemoverel(x: number, y: number): ()` | 19629 | `0x156bb3c` | yes | std-L+B | - |
| 61 | `mousescroll` | `mousescroll(scroll: number): ()` | 19630 | `0x156bb74` | yes | std-L+B | - |
| 62 | `fireclickdetector` | `fireclickdetector(clickdetector: ClickDetector, distance: number?, signal: string?): ()` | 19632 | `0x156bba6` | yes | std-L+B | - |
| 63 | `fireproximityprompt` | `fireproximityprompt(proximityprompt: ProximityPrompt): ()` | 19633 | `0x156bc0f` | yes | std-L+B | - |
| 64 | `firetouchinterest` | `firetouchinterest(source: Instance, target: Instance, touch: boolean): ()` | 19634 | `0x156bc5a` | yes | std-L+B | - |
| 65 | `getcallbackvalue` | `getcallbackvalue(instance: Instance, property: string): Function?` | 19635 | `0x156bcb5` | yes | std-L | - |
| 66 | `getcustomasset` | `getcustomasset(filepath: string): string` | 19636 | `0x156bd08` | yes | std-L+B | - |
| 67 | `gethui` | `gethui(): Instance` | 19637 | `0x156bd42` | yes | std-L | - |
| 68 | `getinstances` | `getinstances(): { Instance }` | 19638 | `0x156bd66` | yes | std-L+B | - |
| 69 | `getnilinstances` | `getnilinstances(): { Instance }` | 19639 | `0x156bd94` | yes | std-L+B | - |
| 70 | `getrendersteppedlist` | `getrendersteppedlist(): { Function }` | 19640 | `0x156bdc5` | yes | pot-only | - |
| 71 | `getnamecallmethod` | `getnamecallmethod(): string?` | 19642 | `0x156bdfc` | yes | std-L+B | - |
| 72 | `getrawmetatable` | `getrawmetatable(object: any): { [any]: any }?` | 19643 | `0x156be2a` | yes | std-L+B | - |
| 73 | `hookmetamethod` | `hookmetamethod(object: Instance | { [any]: any } | any, method: string, hook: Function): Function?` | 19644 | `0x156be69` | yes | std-L+B | - |
| 74 | `isreadonly` | `isreadonly(t: { [any]: any }): boolean` | 19645 | `0x156bedd` | yes | std-L+B | - |
| 75 | `makereadonly` | `makereadonly(t: { [any]: any }): ()` | 19646 | `0x156bf15` | yes | std-L | - |
| 76 | `makewritable` | `makewritable(t: { [any]: any }): ()` | 19647 | `0x156bf4a` | yes | std-L | - |
| 77 | `setnamecallmethod` | `setnamecallmethod(method: string): ()` | 19648 | `0x156bf7f` | yes | std-L+B | - |
| 78 | `setrawmetatable` | `setrawmetatable(object: any, meta: { [any]: any }): any` | 19649 | `0x156bfb6` | yes | std-L+B | - |
| 79 | `setreadonly` | `setreadonly(t: { [any]: any }, readonly: boolean): ()` | 19650 | `0x156bfff` | yes | std-L+B | - |
| 80 | `clearteleportqueue` | `clearteleportqueue(): ()` | 19652 | `0x156c047` | yes | pot-only | - |
| 81 | `getfflag` | `getfflag(fflag: string): string` | 19653 | `0x156c071` | yes | std-L | - |
| 82 | `getfflagtype` | `getfflagtype(fflag: string): string` | 19654 | `0x156c0a2` | yes | pot-only | - |
| 83 | `getfpscap` | `getfpscap(): number` | 19655 | `0x156c0d7` | yes | pot-only | - |
| 84 | `gethwid` | `gethwid(): string` | 19656 | `0x156c0fc` | yes | std-L | - |
| 85 | `getobjects` | `getobjects(asset: string): { Instance }` | 19657 | `0x156c11f` | yes | std-B | - |
| 86 | `httpget` | `httpget(url: string): string` | 19658 | `0x156c158` | yes | std-L+B | - |
| 87 | `identifyexecutor` | `identifyexecutor(): (string, string)` | 19659 | `0x156c186` | yes | std-L+B | - |
| 88 | `messagebox` | `messagebox(text: string, caption: string, flags: number): number` | 19660 | `0x156c1bc` | yes | std-L+B | - |
| 89 | `queueonteleport` | `queueonteleport(code: string): ()` | 19661 | `0x156c20e` | yes | std-L | - |
| 90 | `request` | `request(options: HttpRequest): HttpResponse` | 19662 | `0x156c241` | yes | std-L+B | - |
| 91 | `saveinstance` | `saveinstance(object: Instance?, options: { [any]: any }?): ()` | 19663 | `0x156c27e` | yes | pot-only | - |
| 92 | `setclipboard` | `setclipboard(text: string): ()` | 19664 | `0x156c2cd` | yes | std-L+B | - |
| 93 | `setfflag` | `setfflag(fflag: string, value: any): ()` | 19665 | `0x156c2fd` | yes | pot-only | - |
| 94 | `setfpscap` | `setfpscap(cap: number): ()` | 19666 | `0x156c336` | yes | std-L | - |
| 95 | `setrbxclipboard` | `setrbxclipboard(text: string): ()` | 19667 | `0x156c362` | yes | std-L | - |
| 96 | `getbspval` | `getbspval(instance: Instance, property: string, base64: boolean): string` | 19669 | `0x156c396` | yes | pot-only | - |
| 97 | `gethiddenproperties` | `gethiddenproperties(instance: Instance): { [string]: any }` | 19670 | `0x156c3f0` | yes | pot-only | - |
| 98 | `gethiddenproperty` | `gethiddenproperty(instance: Instance, propertyname: string): (any, boolean)` | 19671 | `0x156c43c` | yes | std-L | - |
| 99 | `getpcd` | `getpcd(trianglemeshpart: Instance): (string, string)` | 19672 | `0x156c499` | yes | pot-only | - |
| 100 | `getproperties` | `getproperties(instance: Instance): { [string]: any }` | 19673 | `0x156c4df` | yes | pot-only | - |
| 101 | `getproximitypromptduration` | `getproximitypromptduration(proximityprompt: ProximityPrompt): number` | 19674 | `0x156c525` | yes | std-L | - |
| 102 | `getsimulationradius` | `getsimulationradius(): number` | 19675 | `0x156c57b` | yes | std-L | - |
| 103 | `isnetworkowner` | `isnetworkowner(instance: Instance): boolean` | 19676 | `0x156c5aa` | yes | std-L | - |
| 104 | `isscriptable` | `isscriptable(instance: Instance, property: string): boolean` | 19677 | `0x156c5e7` | yes | std-L | - |
| 105 | `sethiddenproperty` | `sethiddenproperty(instance: Instance, property: string, value: any): boolean` | 19678 | `0x156c634` | yes | std-L | - |
| 106 | `setproximitypromptduration` | `setproximitypromptduration(proximityprompt: ProximityPrompt, duration: number): ()` | 19679 | `0x156c692` | yes | std-L | - |
| 107 | `setscriptable` | `setscriptable(instance: Instance, property: string, scriptable: boolean): ()` | 19680 | `0x156c6f6` | yes | std-L | - |
| 108 | `setsimulationradius` | `setsimulationradius(simulationradius: number): ()` | 19681 | `0x156c754` | yes | std-L | - |
| 109 | `decompile` | `decompile(target: Function | LuaSourceContainer | string): string` | 19683 | `0x156c798` | yes | std-L | - |
| 110 | `dumpbytecode` | `dumpbytecode(target: Function): string` | 19684 | `0x156c7eb` | yes | pot-only | - |
| 111 | `getcallingscript` | `getcallingscript(): BaseScript?` | 19685 | `0x156c823` | yes | std-L | - |
| 112 | `getloadedmodules` | `getloadedmodules(): { ModuleScript }` | 19686 | `0x156c854` | yes | std-L+B | - |
| 113 | `getrunningscripts` | `getrunningscripts(): { BaseScript }` | 19687 | `0x156c88a` | yes | std-L+B | - |
| 114 | `getscriptbytecode` | `getscriptbytecode(script: BaseScript): string` | 19688 | `0x156c8bf` | yes | std-L+B | - |
| 115 | `getscriptclosure` | `getscriptclosure(script: BaseScript): Function` | 19689 | `0x156c8fe` | yes | std-L+B | - |
| 116 | `getscriptfromthread` | `getscriptfromthread(thread: thread): BaseScript?` | 19690 | `0x156c93e` | yes | std-L | - |
| 117 | `getscripthash` | `getscripthash(script: BaseScript): string` | 19691 | `0x156c980` | yes | std-L+B | - |
| 118 | `getscripts` | `getscripts(): { BaseScript }` | 19692 | `0x156c9bb` | yes | std-L+B | - |
| 119 | `getscriptthread` | `getscriptthread(script: BaseScript): thread?` | 19693 | `0x156c9e9` | yes | pot-only | - |
| 120 | `getthreadidentity` | `getthreadidentity(): number` | 19694 | `0x156ca27` | yes | std-L | - |
| 121 | `setthreadidentity` | `setthreadidentity(identity: number): ()` | 19695 | `0x156ca54` | yes | std-L | - |
| 122 | `cansignalreplicate` | `cansignalreplicate(signal: RBXScriptSignal): boolean` | 19697 | `0x156ca8e` | yes | std-L | - |
| 123 | `firesignal` | `firesignal(signal: RBXScriptSignal, ...: any): ()` | 19698 | `0x156cad4` | yes | std-L | - |
| 124 | `getconnection` | `getconnection(signal: RBXScriptSignal, index: number): Connection` | 19699 | `0x156cb17` | yes | pot-only | - |
| 125 | `getconnections` | `getconnections(signal: RBXScriptSignal): { Connection }` | 19700 | `0x156cb6a` | yes | std-L+B | - |
| 126 | `getsignalarguments` | `getsignalarguments(signal: RBXScriptSignal): { string }` | 19701 | `0x156cbb3` | yes | pot-only | - |
| 127 | `getsignalargumentsinfo` | `getsignalargumentsinfo(signal: RBXScriptSignal): { ArgumentInfo }` | 19702 | `0x156cbfc` | yes | pot-only | - |
| 128 | `getsignalwhitelist` | `getsignalwhitelist(): { SignalWhitelistInfo }` | 19703 | `0x156cc4f` | yes | pot-only | - |
| 129 | `replicatesignal` | `replicatesignal(signal: RBXScriptSignal, ...: any): ()` | 19704 | `0x156cc8e` | yes | std-L | - |
| 130 | `cloneref` | `cloneref(instance: Instance): Instance` | 19706 | `0x156ccd7` | yes | std-L+B | - |
| 131 | `compareinstances` | `compareinstances(a: Instance, b: Instance): boolean` | 19707 | `0x156cd0f` | yes | std-L+B | - |

## 3. Executor namespace tables and class surfaces

### `Instance` (line 19320, RVA `0x15691e6`)

| member | type | RVA | std-L | std-B |
|---|---|---|---|---|
| `new` | `(className: string, parent: Instance?) -> Instance` | `0x15691fb` |  |  |

### `crypt` (line 19463, RVA `0x1569dc3`)

| member | type | RVA | std-L | std-B |
|---|---|---|---|---|
| `base64decode` | `(data: string) -> string` | `0x1569dd4` | L | B |
| `base64encode` | `(data: string) -> string` | `0x1569dfd` | L | B |
| `decrypt` | `(data: string, key: string, iv: string, mode: string) -> string` | `0x1569e26` | L |  |
| `encrypt` | `(data: string, key: string, iv: string?, mode: string?) -> (string, string)` | `0x1569e71` | L |  |
| `generatebytes` | `(amount: number) -> string` | `0x1569ec8` | L |  |
| `generatekey` | `(keylength: number?) -> string` | `0x1569ef4` | L |  |
| `hash` | `(data: string, algorithm: string) -> string` | `0x1569f22` | L | B |
| `hmac` | `(key: string, data: string, algorithm: string) -> string` | `0x1569f56` |  |  |
| `lz4compress` | `(data: string) -> string` | `0x1569f97` | L | B |
| `lz4decompress` | `(data: string, originallength: number) -> string` | `0x1569fbf` | L | B |
| `random` | `(amount: number) -> string` | `0x156a001` | L |  |

### `cache` (line 19477, RVA `0x156a029`)

| member | type | RVA | std-L | std-B |
|---|---|---|---|---|
| `invalidate` | `(instance: Instance) -> ()` | `0x156a03a` | L |  |
| `iscached` | `(instance: Instance) -> boolean` | `0x156a063` | L |  |
| `replace` | `(target: Instance, replacement: Instance) -> ()` | `0x156a08f` | L |  |

### `debug` (line 19483, RVA `0x156a0cd`)

| member | type | RVA | std-L | std-B |
|---|---|---|---|---|
| `traceback` | `(message: string?, level: number?) -> string` | `0x156a0de` |  |  |
| `info` | `(...any) -> ...any` | `0x156a118` |  |  |
| `profilebegin` | `(label: string) -> ()` | `0x156a133` |  |  |
| `profileend` | `() -> ()` | `0x156a159` |  |  |
| `setmemorycategory` | `(tag: string) -> ()` | `0x156a170` |  |  |
| `resetmemorycategory` | `() -> ()` | `0x156a199` |  |  |
| `getcallstack` | `(offset: number) -> { any }` | `0x156a1b9` |  |  |
| `getconstant` | `(func: Function | number, index: number) -> any` | `0x156a1e5` | L | B |
| `getconstants` | `(func: Function | number) -> { any }` | `0x156a224` | L | B |
| `getinfo` | `(func: Function | number, what: string?) -> { [string]: any }` | `0x156a259` | L | B |
| `getproto` | `(func: Function | number, index: number, active: boolean?) -> Function | { Function }` | `0x156a2a2` | L | B |
| `getprotos` | `(func: Function | number) -> { Function }` | `0x156a304` | L | B |
| `getregistry` | `() -> { [any]: any }` | `0x156a33b` |  |  |
| `getsafeenv` | `(object: Function | { [any]: any } | thread) -> any` | `0x156a35f` |  |  |
| `getstack` | `(level: number, index: number?) -> any` | `0x156a3a1` | L | B |
| `getupvalue` | `(func: Function | number, index: number) -> any` | `0x156a3d4` | L | B |
| `getupvalues` | `(func: Function | number) -> { any }` | `0x156a412` | L | B |
| `isvalidlevel` | `(level: number) -> boolean` | `0x156a446` |  |  |
| `setconstant` | `(func: Function | number, index: number, replacement: any) -> ()` | `0x156a471` | L | B |
| `setinfo` | `(func: Function, info: { [string]: any }) -> ()` | `0x156a4c1` |  |  |
| `setname` | `(func: Function | number, name: string) -> ()` | `0x156a4fc` |  |  |
| `setsafeenv` | `(object: Function | { [any]: any } | thread | boolean, safe: boolean?) -> ()` | `0x156a535` |  |  |
| `setstack` | `(level: number, index: number, replacement: any) -> ()` | `0x156a590` | L | B |
| `setupvalue` | `(func: Function | number, index: number, replacement: any) -> ()` | `0x156a5d3` | L | B |

### `Drawing` (line 19510, RVA `0x156a625`)

| member | type | RVA | std-L | std-B |
|---|---|---|---|---|
| `new` | `(("Line") -> DrawingLine) & (("Circle") -> DrawingCircle) & (("Square") -> DrawingSquare) & (("Text") -> DrawingText) & (("Image") -> DrawingImage) & (("Triangle") -> DrawingTriangle) & (("Quad") -> DrawingQuad) & (("Font") -> DrawingFont) & (("Shader") -> DrawingShader) & ((string) -> DrawingObject)` | `0x156a638` | L | B |
| `Fonts` | `{ UI: number, System: number, Plex: number, Monospace: number }` | `0x156a77f` |  |  |

### `DrawingImmediate` (line 19524, RVA `0x156a7cb`)

| member | type | RVA | std-L | std-B |
|---|---|---|---|---|
| `GetPaint` | `(zIndex: number) -> PsmSignal` | `0x156a7e7` |  |  |
| `Line` | `(from: Vector2, to: Vector2, color: Color3, opacity: number, thickness: number) -> ()` | `0x156a811` |  |  |
| `Circle` | `(center: Vector2, radius: number, color: Color3, opacity: number, num_sides: number, thickness: number) -> ()` | `0x156a86f` |  |  |
| `FilledCircle` | `(center: Vector2, radius: number, color: Color3, num_sides: number, opacity: number) -> ()` | `0x156a8e7` |  |  |
| `Triangle` | `(point_a: Vector2, point_b: Vector2, point_c: Vector2, color: Color3, opacity: number, thickness: number) -> ()` | `0x156a952` |  |  |
| `FilledTriangle` | `(point_a: Vector2, point_b: Vector2, point_c: Vector2, color: Color3, opacity: number) -> ()` | `0x156a9ce` |  |  |
| `Rectangle` | `(top_left: Vector2, size: Vector2, color: Color3, opacity: number, rounding: number, thickness: number) -> ()` | `0x156aa3d` |  |  |
| `FilledRectangle` | `(top_left: Vector2, size: Vector2, color: Color3, opacity: number, rounding: number) -> ()` | `0x156aab8` |  |  |
| `Quad` | `(point_a: Vector2, point_b: Vector2, point_c: Vector2, point_d: Vector2, color: Color3, opacity: number, thickness: number) -> ()` | `0x156ab26` |  |  |

### `Regex` (line 19536, RVA `0x156abb3`)

| member | type | RVA | std-L | std-B |
|---|---|---|---|---|
| `new` | `(pattern: string) -> Regex` | `0x156abc4` |  |  |
| `Escape` | `(contents: string) -> string` | `0x156abe6` |  |  |

### `WebSocket` (line 19541, RVA `0x156ac10`)

| member | type | RVA | std-L | std-B |
|---|---|---|---|---|
| `connect` | `(url: string) -> WebSocket` | `0x156ac25` | L | B |
| `new` | `(url: string) -> WebSocket` | `0x156ac4b` | L |  |

### `PsmSignal` (line 19546, RVA `0x156ac70`)

| member | type | RVA | std-L | std-B |
|---|---|---|---|---|
| `new` | `() -> PsmSignal` | `0x156ac70` |  |  |

### `Signal` (line 19547, RVA `0x156ac9c`)

| member | type | RVA | std-L | std-B |
|---|---|---|---|---|
| `new` | `() -> PsmSignal` | `0x156ac9c` |  |  |

### `oth` (line 19549, RVA `0x156acc6`)

| member | type | RVA | std-L | std-B |
|---|---|---|---|---|
| `get_original_thread` | `() -> thread` | `0x156acd5` |  |  |
| `get_root_callback` | `() -> Function` | `0x156acf9` |  |  |
| `hook` | `(target: Function, hook: Function) -> ()` | `0x156ad1d` |  |  |
| `is_hook_thread` | `() -> boolean` | `0x156ad4e` |  |  |
| `unhook` | `(target: Function) -> ()` | `0x156ad6e` |  |  |

### `raknet` (line 19557, RVA `0x156ad94`)

| member | type | RVA | std-L | std-B |
|---|---|---|---|---|
| `add_receive_hook` | `(callback: (packet: RakNetPacket) -> ()) -> ()` | `0x156ada6` |  |  |
| `add_send_hook` | `(callback: (packet: RakNetPacket) -> ()) -> ()` | `0x156ade9` |  |  |
| `remove_receive_hook` | `(callback: Function) -> ()` | `0x156ae29` |  |  |
| `remove_send_hook` | `(callback: Function) -> ()` | `0x156ae5b` |  |  |
| `send` | `(packet: buffer | { any } | string, priority: number, reliability: number, orderingChannel: number) -> ()` | `0x156ae8a` |  |  |

### Class surfaces (executor extern types)

#### `DrawingObject` extends `None` (line 19349, RVA `0x1569440`)

| member | kind | declaration | RVA |
|---|---|---|---|
| `Visible` | field | `boolean` | `0x1569467` |
| `ZIndex` | field | `number` | `0x1569479` |
| `Transparency` | field | `number` | `0x1569489` |
| `Color` | field | `Color3` | `0x156949f` |
| `Destroy` | method | `function Destroy(self): ()` | `0x15694ae` |
| `Remove` | method | `function Remove(self): ()` | `0x15694ca` |

#### `DrawingLine` extends `DrawingObject` (line 19358, RVA `0x15694ea`)

| member | kind | declaration | RVA |
|---|---|---|---|
| `From` | field | `Vector2` | `0x1569525` |
| `To` | field | `Vector2` | `0x1569534` |
| `Thickness` | field | `number` | `0x1569541` |

#### `DrawingCircle` extends `DrawingObject` (line 19364, RVA `0x1569559`)

| member | kind | declaration | RVA |
|---|---|---|---|
| `Position` | field | `Vector2` | `0x1569596` |
| `Radius` | field | `number` | `0x15695a9` |
| `Thickness` | field | `number` | `0x15695b9` |
| `Filled` | field | `boolean` | `0x15695cc` |
| `NumSides` | field | `number` | `0x15695dd` |

#### `DrawingSquare` extends `DrawingObject` (line 19372, RVA `0x15695f4`)

| member | kind | declaration | RVA |
|---|---|---|---|
| `Position` | field | `Vector2` | `0x1569631` |
| `Size` | field | `Vector2` | `0x1569644` |
| `Thickness` | field | `number` | `0x1569653` |
| `Filled` | field | `boolean` | `0x1569666` |

#### `DrawingText` extends `DrawingObject` (line 19379, RVA `0x156967c`)

| member | kind | declaration | RVA |
|---|---|---|---|
| `Text` | field | `string` | `0x15696b7` |
| `Size` | field | `number` | `0x15696c5` |
| `Center` | field | `boolean` | `0x15696d3` |
| `Outline` | field | `boolean` | `0x15696e4` |
| `OutlineColor` | field | `Color3` | `0x15696f6` |
| `Position` | field | `Vector2` | `0x156970c` |
| `Font` | field | `number` | `0x156971f` |
| `TextBounds` | field | `Vector2` | `0x156972d` |

#### `DrawingImage` extends `DrawingObject` (line 19390, RVA `0x1569747`)

| member | kind | declaration | RVA |
|---|---|---|---|
| `Data` | field | `string` | `0x1569783` |
| `Size` | field | `Vector2` | `0x1569791` |
| `Position` | field | `Vector2` | `0x15697a0` |
| `Rounding` | field | `number` | `0x15697b3` |

#### `DrawingTriangle` extends `DrawingObject` (line 19397, RVA `0x15697ca`)

| member | kind | declaration | RVA |
|---|---|---|---|
| `PointA` | field | `Vector2` | `0x1569809` |
| `PointB` | field | `Vector2` | `0x156981a` |
| `PointC` | field | `Vector2` | `0x156982b` |
| `Thickness` | field | `number` | `0x156983c` |
| `Filled` | field | `boolean` | `0x156984f` |

#### `DrawingQuad` extends `DrawingObject` (line 19405, RVA `0x1569865`)

| member | kind | declaration | RVA |
|---|---|---|---|
| `PointA` | field | `Vector2` | `0x15698a0` |
| `PointB` | field | `Vector2` | `0x15698b1` |
| `PointC` | field | `Vector2` | `0x15698c2` |
| `PointD` | field | `Vector2` | `0x15698d3` |
| `Thickness` | field | `number` | `0x15698e4` |
| `Filled` | field | `boolean` | `0x15698f7` |

#### `DrawingFont` extends `DrawingObject` (line 19414, RVA `0x156990d`)

| member | kind | declaration | RVA |
|---|---|---|---|
| `Data` | field | `string` | `0x1569948` |

#### `DrawingShader` extends `DrawingObject` (line 19418, RVA `0x156995b`)

| member | kind | declaration | RVA |
|---|---|---|---|
| `Vertex` | field | `string` | `0x1569998` |
| `Pixel` | field | `string` | `0x15699a8` |
| `Position` | field | `Vector2` | `0x15699b7` |
| `Size` | field | `Vector2` | `0x15699ca` |
| `Create` | method | `function Create(self): ()` | `0x15699d9` |

#### `Regex` extends `None` (line 19426, RVA `0x15699f9`)

| member | kind | declaration | RVA |
|---|---|---|---|
| `Match` | method | `function Match(self, contents: string): RegexMatch` | `0x1569a18` |
| `MatchMany` | method | `function MatchMany(self, contents: string): { RegexMatch }` | `0x1569a4c` |
| `Replace` | method | `function Replace(self, contents: string, replacement: string): string` | `0x1569a88` |

#### `WebSocket` extends `None` (line 19432, RVA `0x1569ad4`)

| member | kind | declaration | RVA |
|---|---|---|---|
| `OnMessage` | field | `RBXScriptSignal` | `0x1569af7` |
| `OnClose` | field | `RBXScriptSignal` | `0x1569b13` |
| `Send` | method | `function Send(self, message: string): ()` | `0x1569b2d` |
| `Close` | method | `function Close(self): ()` | `0x1569b57` |

#### `PsmConnection` extends `None` (line 19439, RVA `0x1569b76`)

| member | kind | declaration | RVA |
|---|---|---|---|
| `Disconnect` | method | `function Disconnect(self): ()` | `0x1569b9d` |

#### `PsmSignal` extends `None` (line 19443, RVA `0x1569bc1`)

| member | kind | declaration | RVA |
|---|---|---|---|
| `Connect` | method | `function Connect(self, callback: Function): PsmConnection` | `0x1569be4` |
| `Once` | method | `function Once(self, callback: Function): PsmConnection` | `0x1569c1f` |
| `Wait` | method | `function Wait(self): (...any)` | `0x1569c57` |
| `Fire` | method | `function Fire(self, ...: any): ()` | `0x1569c76` |

#### `RakNetPacket` extends `None` (line 19450, RVA `0x1569c9e`)

| member | kind | declaration | RVA |
|---|---|---|---|
| `PacketId` | field | `number` | `0x1569cc4` |
| `Size` | field | `number` | `0x1569cd6` |
| `Priority` | field | `number` | `0x1569ce4` |
| `AsBuffer` | field | `buffer` | `0x1569cf6` |
| `AsArray` | field | `{ any }` | `0x1569d08` |
| `AsString` | field | `string` | `0x1569d1a` |
| `Reliability` | field | `number` | `0x1569d2c` |
| `OrderingChannel` | field | `number` | `0x1569d41` |
| `SetData` | method | `function SetData(self, data: buffer | { any } | string | { number }): ()` | `0x1569d5a` |
| `Block` | method | `function Block(self): ()` | `0x1569da4` |

### Type aliases (executor block)

`Function` (line 19325), `Dictionary` (line 19326), `Connection` (line 19327), `HttpRequest` (line 19329), `HttpResponse` (line 19337), `ArgumentInfo` (line 19345), `SignalWhitelistInfo` (line 19346), `RegexMatch` (line 19347)

### Shape notes (verified from TS text)

- `Drawing.new` is an intersection of overloads over the string tag: `Line`, `Circle`, `Square`, `Text`, `Image`, `Triangle`, `Quad`, `Font`, `Shader`, plus `string -> DrawingObject`. `Drawing.Fonts` = `UI`, `System`, `Plex`, `Monospace`.
- `DrawingImmediate` is its own namespace with no `new`.
- `WebSocket` namespace declares `connect` and `new` only. Class members are `Send`, `Close`, `OnMessage`, `OnClose`. No `OnOpen`, no `OnError`, no `receive`.
- `Regex` appears both as a namespace (`new`, `Escape`) and as a class (`Match`, `MatchMany`, `Replace`).
- `debug` is declared twice: executor table (line 19483) and Luau base (line 26749).
- `loadstring` is declared twice: executor (line 19582) and Luau base (line 26594).
- `Instance` is declared at base line 19065 (`new`) and again in the executor block at line 19320 (`new`).

## 4. Standard-sUNC coverage

Two standard references are used. (a) The brief standard list, user-supplied. (b) The CorvusExec UNC ledger `00 UNC COVERAGE.md`, expanded to individual names. No Synapse X v2.2.0 text is in any local file I read, so Synapse-signature deltas are NOT verified and not claimed. The ledger has names only, no signatures.

### 4a. Brief standard list: 97 tokens, present 83, missing 14

Present (token -> Potassium key):

`identifyexecutor`->`identifyexecutor`, `getrawmetatable`->`getrawmetatable`, `setrawmetatable`->`setrawmetatable`, `hookfunction`->`hookfunction`, `hookmetamethod`->`hookmetamethod`, `getnamecallmethod`->`getnamecallmethod`, `setnamecallmethod`->`setnamecallmethod`, `newcclosure`->`newcclosure`, `isexecutorclosure`->`isexecutorclosure`, `loadstring`->`loadstring`, `request`->`request`, `HttpGet`->`httpget`, `isfile`->`isfile`, `writefile`->`writefile`, `readfile`->`readfile`, `makefolder`->`makefolder`, `delfile`->`delfile`, `delfolder`->`delfolder`, `listfiles`->`listfiles`, `Drawing.new`->`Drawing.new`, `cloneref`->`cloneref`, `compareinstances`->`compareinstances`, `fireclickdetector`->`fireclickdetector`, `fireproximityprompt`->`fireproximityprompt`, `firetouchinterest`->`firetouchinterest`, `getconnections`->`getconnections`, `getgc`->`getgc`, `getgenv`->`getgenv`, `getrenv`->`getrenv`, `getreg`->`getreg`, `getsenv`->`getsenv`, `getinstances`->`getinstances`, `getnilinstances`->`getnilinstances`, `getscripts`->`getscripts`, `getloadedmodules`->`getloadedmodules`, `getrunningscripts`->`getrunningscripts`, `getobjects`->`getobjects`, `getscriptbytecode`->`getscriptbytecode`, `getscripthash`->`getscripthash`, `getscriptclosure`->`getscriptclosure`, `getupvalue`->`debug.getupvalue`, `getupvalues`->`debug.getupvalues`, `getconstant`->`debug.getconstant`, `getconstants`->`debug.getconstants`, `getprotos`->`debug.getprotos`, `getproto`->`debug.getproto`, `setupvalue`->`debug.setupvalue`, `setconstant`->`debug.setconstant`, `debug.getupvalues`->`debug.getupvalues`, `debug.setupvalue`->`debug.setupvalue`, `debug.getconstants`->`debug.getconstants`, `debug.setconstant`->`debug.setconstant`, `debug.getproto`->`debug.getproto`, `debug.getprotos`->`debug.getprotos`, `debug.getstack`->`debug.getstack`, `debug.setstack`->`debug.setstack`, `debug.getinfo`->`debug.getinfo`, `lz4compress`->`crypt.lz4compress`, `lz4decompress`->`crypt.lz4decompress`, `crypt.base64encode`->`crypt.base64encode`, `crypt.base64decode`->`crypt.base64decode`, `crypt.hash`->`crypt.hash`, `rconsolecreate`->`rconsolecreate`, `rconsoleprint`->`rconsoleprint`, `rconsoleclear`->`rconsoleclear`, `rconsoleinput`->`rconsoleinput`, `rconsolesettitle`->`rconsolesettitle`, `rconsolewarn`->`rconsolewarn`, `rconsoledestroy`->`rconsoledestroy`, `WebSocket.connect`->`WebSocket.connect`, `messagebox`->`messagebox`, `setclipboard`->`setclipboard`, `mouse1click`->`mouse1click`, `mouse2click`->`mouse2click`, `mousescroll`->`mousescroll`, `mousemoveabs`->`mousemoveabs`, `mousemoverel`->`mousemoverel`, `keypress`->`keypress`, `keyrelease`->`keyrelease`, `restorefunction`->`restorefunction`, `getcustomasset`->`getcustomasset`, `setreadonly`->`setreadonly`, `isreadonly`->`isreadonly`

Missing. TS word hits = count of TS lines containing the bare name. Raw = byte-substring count in the whole file. Neither is a declaration.

| token | TS word hits | raw file hits |
|---|---|---|
| `checkcaller` | 0 | 0 |
| `getscriptfunction` | 0 | 0 |
| `getlocal` | 1 | 1 |
| `getlocals` | 1 | 0 |
| `setproto` | 0 | 0 |
| `setlocal` | 2 | 3 |
| `crypt.hex` | 2 | 0 |
| `rconsolename` | 0 | 0 |
| `getclipboard` | 0 | 0 |
| `mouse1down` | 0 | 0 |
| `mouse1up` | 0 | 0 |
| `mouse2down` | 0 | 0 |
| `mouse2up` | 0 | 0 |
| `replaceclosure` | 0 | 0 |

Potassium-specific brief tokens:

- `decompile`: `decompile`
- `dumpstring`: NOT declared (TS word hits 0, raw 0)
- `queue_on_teleport`: `queueonteleport`
- `saveinstance`: `saveinstance`
- `getexecutorname`: NOT declared (TS word hits 0, raw 0)
- `getclipboard`: NOT declared (TS word hits 0, raw 0)
- `loadfile`: `loadfile`
- `dofile`: `dofile`
- `printidentity`: NOT declared (TS word hits 1, raw 1)

### 4b. CorvusExec UNC ledger: 160 expanded tokens, declared in Potassium 121, not declared 39

Not declared. Ledger status shown. A `REAL` status means CorvusExec implements it, not that Potassium does.

| ledger section | token | ledger status |
|---|---|---|
| Identity | `getexecutorname` | REAL |
| Identity | `getexecutorsurface` | REAL |
| Identity | `get_user_identifier` | REAL |
| Environment / registry | `getfenv` | REAL |
| Environment / registry | `setfenv` | REAL |
| Environment / registry | `getfastflag` | REAL |
| Metatable | `makewriteable` | REAL |
| Metatable | `make_writeable` | REAL |
| Closure | `isxclosure` | REAL |
| Closure | `checkclosure` | REAL |
| Closure | `clonefunction` | REAL |
| Closure | `hookfunc` | REAL |
| Closure | `replaceclosure` | REAL |
| Closure | `restorefunc` | REAL |
| Script | `getscriptfunction` | REAL |
| Instance | `clonereference` | REAL |
| Instance | `firetouchtransmitter` | REAL |
| HTTP | `httppost` | REAL |
| HTTP | `HttpPost` | REAL |
| HTTP | `http_request` | REAL |
| Clipboard / UI | `getclipboard` | REAL |
| Clipboard / UI | `console*` | REAL |
| Drawing | `getrenderproperty` | REAL |
| Drawing | `setrenderproperty` | REAL |
| Drawing | `cleardrawcache` | REAL |
| Drawing | `isrenderobj` | REAL |
| Drawing | `getcustomassetasync` | REAL |
| Drawing | `getsynasset` | REAL |
| Input | `iswindowactive` | REAL |
| Input | `isgameactive` | REAL |
| Misc | `checkcaller` | REAL |
| Misc | `getidentity` | REAL |
| Misc | `getthreadcontext` | REAL |
| Misc | `setidentity` | REAL |
| Misc | `setthreadcontext` | REAL |
| Misc | `require` | REAL |
| Misc | `getfpsms` | REAL |
| Misc | `startdcompoverlay` | REAL |
| Misc | `stopdcompoverlay` | REAL |

Declared, ledger token -> Potassium key:

`identifyexecutor`->`identifyexecutor`, `gethwid`->`gethwid`, `get_hwid`->`gethwid`, `getgenv`->`getgenv`, `getrenv`->`getrenv`, `getreg`->`getreg`, `getsenv`->`getsenv`, `getfflag`->`getfflag`, `cache.iscached`->`cache.iscached`, `cache.invalidate`->`cache.invalidate`, `cache.replace`->`cache.replace`, `getrawmetatable`->`getrawmetatable`, `setrawmetatable`->`setrawmetatable`, `isreadonly`->`isreadonly`, `setreadonly`->`setreadonly`, `makewritable`->`makewritable`, `make_readonly`->`makereadonly`, `makereadonly`->`makereadonly`, `getnamecallmethod`->`getnamecallmethod`, `setnamecallmethod`->`setnamecallmethod`, `hookmetamethod`->`hookmetamethod`, `iscclosure`->`iscclosure`, `islclosure`->`islclosure`, `isexecutorclosure`->`isexecutorclosure`, `newcclosure`->`newcclosure`, `newlclosure`->`newlclosure`, `hookfunction`->`hookfunction`, `restorefunction`->`restorefunction`, `debug.getinfo`->`debug.getinfo`, `debug.getupvalue`->`debug.getupvalue`, `debug.getupvalues`->`debug.getupvalues`, `debug.setupvalue`->`debug.setupvalue`, `debug.getconstants`->`debug.getconstants`, `debug.getconstant`->`debug.getconstant`, `debug.setconstant`->`debug.setconstant`, `debug.getproto`->`debug.getproto`, `debug.getprotos`->`debug.getprotos`, `debug.getstack`->`debug.getstack`, `debug.setstack`->`debug.setstack`, `getfunctionhash`->`getfunctionhash`, `gethiddenproperty`->`gethiddenproperty`, `sethiddenproperty`->`sethiddenproperty`, `isscriptable`->`isscriptable`, `setscriptable`->`setscriptable`, `getcallbackvalue`->`getcallbackvalue`, `getscripts`->`getscripts`, `getloadedmodules`->`getloadedmodules`, `getrunningscripts`->`getrunningscripts`, `getscriptclosure`->`getscriptclosure`, `getscriptbytecode`->`getscriptbytecode`, `getscripthash`->`getscripthash`, `getscriptfromthread`->`getscriptfromthread`, `decompile`->`decompile`, `getinstances`->`getinstances`, `getnilinstances`->`getnilinstances`, `cloneref`->`cloneref`, `compareinstances`->`compareinstances`, `gethui`->`gethui`, `fireclickdetector`->`fireclickdetector`, `fireproximityprompt`->`fireproximityprompt`, `firetouchinterest`->`firetouchinterest`, `firesignal`->`firesignal`, `getconnections`->`getconnections`, `getcallingscript`->`getcallingscript`, `writefile`->`writefile`, `readfile`->`readfile`, `appendfile`->`appendfile`, `delfile`->`delfile`, `delfolder`->`delfolder`, `isfile`->`isfile`, `isfolder`->`isfolder`, `makefolder`->`makefolder`, `listfiles`->`listfiles`, `loadfile`->`loadfile`, `dofile`->`dofile`, `httpget`->`httpget`, `HttpGet`->`httpget`, `request`->`request`, `crypt.encrypt`->`crypt.encrypt`, `crypt.decrypt`->`crypt.decrypt`, `crypt.hash`->`crypt.hash`, `crypt.base64encode`->`crypt.base64encode`, `crypt.base64decode`->`crypt.base64decode`, `crypt.generatebytes`->`crypt.generatebytes`, `crypt.generatekey`->`crypt.generatekey`, `crypt.random`->`crypt.random`, `lz4compress`->`crypt.lz4compress`, `lz4decompress`->`crypt.lz4decompress`, `getgc`->`getgc`, `filtergc`->`filtergc`, `cansignalreplicate`->`cansignalreplicate`, `replicatesignal`->`replicatesignal`, `setclipboard`->`setclipboard`, `setrbxclipboard`->`setrbxclipboard`, `messagebox`->`messagebox`, `queue_on_teleport`->`queueonteleport`, `rconsole*`->`rconsoleclear`, `Drawing.new`->`Drawing.new`, `DrawingImmediate`->`DrawingImmediate`, `getcustomasset`->`getcustomasset`, `mouse1click`->`mouse1click`, `mouse1press`->`mouse1press`, `mouse1release`->`mouse1release`, `mouse2*`->`mouse2click`, `mousemoveabs`->`mousemoveabs`, `mousemoverel`->`mousemoverel`, `mousescroll`->`mousescroll`, `keypress`->`keypress`, `keyrelease`->`keyrelease`, `isrbxactive`->`isrbxactive`, `WebSocket.connect`->`WebSocket.connect`, `WebSocket.new`->`WebSocket.new`, `getthreadidentity`->`getthreadidentity`, `setthreadidentity`->`setthreadidentity`, `loadstring`->`loadstring`, `isnetworkowner`->`isnetworkowner`, `setfpscap`->`setfpscap`, `getsimulationradius`->`getsimulationradius`, `setsimulationradius`->`setsimulationradius`, `getproximitypromptduration`->`getproximitypromptduration`, `setproximitypromptduration`->`setproximitypromptduration`

## 5. Potassium-exclusive surface (declared, in neither standard list)

Excludes the brief Potassium-specific tokens (`decompile`, `queue_on_teleport`, `saveinstance`, `loadfile`, `dofile`), which section 2 labels `pot-only` because they are not in the standard lists. Those five are listed in section 4a.

Executor members matched by neither list: 137 total, of which 29 top-level functions, the rest namespace members, class methods and class fields. Wrapper names not matched: 23 (Drawing, DrawingCircle, DrawingFont, DrawingImage, DrawingLine, DrawingObject, DrawingQuad, DrawingShader, DrawingSquare, DrawingText, DrawingTriangle, Instance, PsmConnection, PsmSignal, RakNetPacket, Regex, Signal, WebSocket, cache, crypt, debug, oth, raknet).

`Drawing.Fonts`, `DrawingCircle#Filled`, `DrawingCircle#NumSides`, `DrawingCircle#Position`, `DrawingCircle#Radius`, `DrawingCircle#Thickness`, `DrawingFont#Data`, `DrawingImage#Data`, `DrawingImage#Position`, `DrawingImage#Rounding`, `DrawingImage#Size`, `DrawingImmediate.Circle`, `DrawingImmediate.FilledCircle`, `DrawingImmediate.FilledRectangle`, `DrawingImmediate.FilledTriangle`, `DrawingImmediate.GetPaint`, `DrawingImmediate.Line`, `DrawingImmediate.Quad`, `DrawingImmediate.Rectangle`, `DrawingImmediate.Triangle`, `DrawingLine#From`, `DrawingLine#Thickness`, `DrawingLine#To`, `DrawingObject#Color`, `DrawingObject#Destroy`, `DrawingObject#Remove`, `DrawingObject#Transparency`, `DrawingObject#Visible`, `DrawingObject#ZIndex`, `DrawingQuad#Filled`, `DrawingQuad#PointA`, `DrawingQuad#PointB`, `DrawingQuad#PointC`, `DrawingQuad#PointD`, `DrawingQuad#Thickness`, `DrawingShader#Create`, `DrawingShader#Pixel`, `DrawingShader#Position`, `DrawingShader#Size`, `DrawingShader#Vertex`, `DrawingSquare#Filled`, `DrawingSquare#Position`, `DrawingSquare#Size`, `DrawingSquare#Thickness`, `DrawingText#Center`, `DrawingText#Font`, `DrawingText#Outline`, `DrawingText#OutlineColor`, `DrawingText#Position`, `DrawingText#Size`, `DrawingText#Text`, `DrawingText#TextBounds`, `DrawingTriangle#Filled`, `DrawingTriangle#PointA`, `DrawingTriangle#PointB`, `DrawingTriangle#PointC`, `DrawingTriangle#Thickness`, `Instance.new`, `PsmConnection#Disconnect`, `PsmSignal#Connect`, `PsmSignal#Fire`, `PsmSignal#Once`, `PsmSignal#Wait`, `PsmSignal.new`, `RakNetPacket#AsArray`, `RakNetPacket#AsBuffer`, `RakNetPacket#AsString`, `RakNetPacket#Block`, `RakNetPacket#OrderingChannel`, `RakNetPacket#PacketId`, `RakNetPacket#Priority`, `RakNetPacket#Reliability`, `RakNetPacket#SetData`, `RakNetPacket#Size`, `Regex#Match`, `Regex#MatchMany`, `Regex#Replace`, `Regex.Escape`, `Regex.new`, `Signal.new`, `WebSocket#Close`, `WebSocket#OnClose`, `WebSocket#OnMessage`, `WebSocket#Send`, `clearteleportqueue`, `create_comm_channel`, `crypt.hmac`, `debug.getcallstack`, `debug.getregistry`, `debug.getsafeenv`, `debug.info`, `debug.isvalidlevel`, `debug.profilebegin`, `debug.profileend`, `debug.resetmemorycategory`, `debug.setinfo`, `debug.setmemorycategory`, `debug.setname`, `debug.setsafeenv`, `debug.traceback`, `dumpbytecode`, `get_comm_channel`, `getactors`, `getactorthreads`, `getbspval`, `getconnection`, `getdeletedactors`, `getfflagtype`, `getfpscap`, `gethiddenproperties`, `getpcd`, `getproperties`, `getrendersteppedlist`, `getscriptthread`, `getsignalarguments`, `getsignalargumentsinfo`, `getsignalwhitelist`, `gettenv`, `is_parallel`, `isfunctionhooked`, `isnewcclosure`, `isourthread`, `keytap`, `oth.get_original_thread`, `oth.get_root_callback`, `oth.hook`, `oth.is_hook_thread`, `oth.unhook`, `raknet.add_receive_hook`, `raknet.add_send_hook`, `raknet.remove_receive_hook`, `raknet.remove_send_hook`, `raknet.send`, `run_on_actor`, `run_on_thread`, `setfflag`, `setstackhidden`

## 6. Deltas

- Name-level only. Signature-level deltas vs Synapse X v2.2.0 are NOT verified (no local spec, ledger has no signatures).
- Missing vs brief list: 14 of 97 tokens (section 4a).
- Missing vs CorvusExec ledger: 39 of 160 expanded tokens (section 4b). Many ledger rows are CorvusExec-only names that Potassium may not expose.
- Potassium-exclusive callables: 137 (section 5).
- Duplicate declarations with base: `loadstring`, `debug`, `Instance` (section 3).
- All executor top-level declarations sit inside the brief RVA range `0x14a02c1..0x1610905` (section 2 `in-brief` column). One raw `declare` regex hit at RVA `0x161deb7` lies past the brief end; it was not classified in this pass.

## 7. Summary

- Executor top-level callables: 131.
- Executor namespace members: 66 across 12 namespaces.
- Executor class members: 69 across 15 classes.
- Brief list present/missing: 83/14 of 97.
- Ledger tokens present/missing: 121/39 of 160.
- Potassium-exclusive members (neither list): 137, of which 29 top-level functions.
- Not done: Synapse X v2.2.0 signature deltas (no local spec). Native-side confirmation that each declaration is callable (Monaco text is autocomplete only).

## 8. Method

- Parsed raw `.rdata` bytes as latin-1 (1 byte = 1 char) from RVA `0x14a00df` to `0x1620000`. Line numbers are 1-based in that text; RVA of line k = base + byte offset.
- Namespaces parsed from `declare X: {` to `}`. Classes parsed from `declare extern type ... with` to `end`. Multi-line member values joined with single spaces.
- Region by line number: executor functions 19565..19707, executor namespaces 19320..19563, executor classes 19349..19462, executor aliases 19325..19348. Line numbers are in the CRLF-split text (1 line per CRLF/CR/LF).
- Monaco declarations are autocomplete text. Presence means Potassium advertises the name in its editor surface, not that the runtime implements it.
