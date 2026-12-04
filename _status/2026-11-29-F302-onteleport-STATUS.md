---
date: 2026-11-30
scope: F302 — OnTeleport lambda body + registration path
status: IN-PROGRESS
---

Working. Target VA = `0x1804e1240` (TD for `void OnTeleport(RBX::Instance*)` per F158).

Approach:
1. Open DLL build-A, fall through to build-B if absent
2. Enumerate xrefs to `0x1804e1240`
3. 4-encoding grep for Teleport*/Replicated*/PlaceId/GameId
4. Back-track from TD xref to containing wrapper + registration site
5. Walk lambda body, classify as UI-cleanup / WS-reconnect / sticky-script / L-recapture
