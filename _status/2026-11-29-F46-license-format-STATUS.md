# F46 STATUS — DONE

Written: `2026-11-29-F46-license-format.md`

Verdict: Potassium.dll has ZERO in-process license verification material at rest. No brand strings, no UUIDs, no license vocab, no Discord webhooks, no custom pubkey blob. Only PEM cert @ VA 0x180485fb1 is GTS Root R4 / WE1 intermediate (public Google Trust Services CA, part of libcurl's bundled CA store for TLS verify).

License gate is external to runtime.dll — lives in loader.exe / web portal. CorvusExec's `corvus_external/` already matches this posture (hybrid architecture MEMORY #-1).
