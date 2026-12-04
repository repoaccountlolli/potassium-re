# F267 STATUS — getinstances / getnilinstances / gethui / cloneref

Started 2026-11-30.

Target: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` (10,548,736 bytes).

FNV-1a-32 hashes (seed 0x811C9DC5, prime 0x01000193):
- `getinstances`      0xD4D5A135
- `getnilinstances`   0x83CD1BDE
- `gethui`            0xB8AB2833
- `cloneref`          0x6A9835AB
- `GetDescendants`    0x30F11CE1
- `GetChildren`       0xD82AF810
- `Parent`            0xC156EE1D
- `ScreenGui`         0xE2300634
- `CoreGui`           0xA34035F9
- `PlayerGui`         0x1789FDDB
- `game`              0x4249D707

Phases:
1. Load Potassium.dll in REA, scan .rdata XOR-0xC4 pass for name literals
2. Locate FNV constants in .text for the 4 dispatch slots
3. Walk dispatch to body, decompile each
4. Byte-cite walk / Parent==nullptr / hidden ScreenGui / cloneref table
