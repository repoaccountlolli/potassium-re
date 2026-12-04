# F145 STATUS: DONE

- Task: identify REAL Luau preresume handler body (post F31 falsification of FUN_180343AE0)
- Binary: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
- Result: **No static cb.preresume install site exists in Potassium.dll at rest.** All 8 `48 89 ?? F8 06 00 00` hits classified:
  - 5× stack-local `[rbp+0x6F8]` (CryptoPP temp slots)
  - 1× std::string SSO data ptr `[rdi+0x6F8]`
  - 2× libcurl SMTP state-struct init (F31 site + new F145 site 8 both proven via companion 3-digit SMTP code parser at 0x1803456D0)
- Plan §1 line 30 cb-install VAs: FALSIFIED in full
- Final deliverable: `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F145-real-preresume.md`
- Next-step scopes suggested (parent-owned): F146 userthread enum, F147 interrupt-NULL enum, F148 indirect-via-lookup-table enum, F149 reconsider preresume usage
