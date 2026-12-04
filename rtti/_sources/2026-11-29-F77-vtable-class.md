# F77 — vtable→class mapping via RTTI (byte-cited)

**Binary:** `Potassium.dll` (10,548,736 B)
**Approach:** XOR-0xC4 .rdata in memory → walk `[vtable-8]` → COL (sig=1 64-bit) → TypeDescriptor @ ImageBase+pTD → name @ +0x10 → Caesar-5 letters-only decode.

## Obfuscation layers (byte-cited this session)

1. **XOR-0xC4** per byte over entire `.rdata` section (F07/F16 finding re-verified: raw `.rdata` has 0 pointers to `.text`; after XOR-C4 has 9,250).
2. **Caesar+5 letters-only** over RTTI class-name strings inside the XOR-decoded buffer. E.g. encoded `.?AVHtrunqjJwwtw@Qzfz@@` → decoded `.?AVCompileError@Luau@@` (shift-back 5, wrap, non-letters untouched).

## Totals

- vtable candidates (runs ≥3): **360**
- COL-shaped (prev QWORD decodes to .rdata): **309**
- COL validated (sig∈{0,1} + pSelf match): **279**
- distinct class names: **198**

## Top 30 classes by vtable count

| # | class name | vtable count |
|---|---|---:|
| 1 | `.?AV?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@V?$AbstractPolicyHolder@UAdditiveCipherAbs` | 8 |
| 2 | `.?AV?$CipherModeFinalTemplate_ExternalCipher@V?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@` | 8 |
| 3 | `.?AVGCTR@GCM_Base@CryptoPP@@` | 4 |
| 4 | `.?AVRSAFunction@CryptoPP@@` | 3 |
| 5 | `.?AV?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$CFB_EncryptionTemplate@V?$AbstractPolicyHolder@VCFB_CipherAbstrac` | 3 |
| 6 | `.?AV?$GCM_Final@VRijndael@CryptoPP@@$5A@$55@CryptoPP@@` | 3 |
| 7 | `.?AV?$GCM_Final@VRijndael@CryptoPP@@$5A@$5A@@CryptoPP@@` | 3 |
| 8 | `.?AV?$TF_EncryptorImpl@U?$TF_CryptoSchemeOptions@V?$TF_ES@URSA@CryptoPP@@V?$OAEP@VSHA701@CryptoPP@@VP6818_MGF6@7` | 3 |
| 9 | `.?AV?$CipherModeFinalTemplate_ExternalCipher@V?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$CFB_DecryptionTemplate@` | 3 |
| 10 | `.?AV?$CipherModeFinalTemplate_ExternalCipher@V?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$CFB_EncryptionTemplate@` | 3 |
| 11 | `.?AV?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$CFB_DecryptionTemplate@V?$AbstractPolicyHolder@VCFB_CipherAbstrac` | 3 |
| 12 | `.?AVWalker@ByteQueue@CryptoPP@@` | 2 |
| 13 | `.?AVBERGeneralDecoder@CryptoPP@@` | 2 |
| 14 | `.?AVDERGeneralEncoder@CryptoPP@@` | 2 |
| 15 | `.?AVBERSequenceDecoder@CryptoPP@@` | 2 |
| 16 | `.?AVDERSequenceEncoder@CryptoPP@@` | 2 |
| 17 | `.?AVHashFilter@CryptoPP@@` | 2 |
| 18 | `.?AVArraySink@CryptoPP@@` | 2 |
| 19 | `.?AVArrayXorSink@CryptoPP@@` | 2 |
| 20 | `.?AVBitBucket@CryptoPP@@` | 2 |
| 21 | `.?AVPK_DefaultEncryptionFilter@CryptoPP@@` | 2 |
| 22 | `.?AV?$CipherModeFinalTemplate_ExternalCipher@VECB_OneWay@CryptoPP@@@CryptoPP@@` | 2 |
| 23 | `.?AV?$CipherModeFinalTemplate_ExternalCipher@VCBC_Encryption@CryptoPP@@@CryptoPP@@` | 2 |
| 24 | `.?AV?$CipherModeFinalTemplate_ExternalCipher@VCBC_Decryption@CryptoPP@@@CryptoPP@@` | 2 |
| 25 | `.?AV?$StringSinkTemplate@V?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@7@@std@@@CryptoPP@@` | 2 |
| 26 | `.?AVStringStore@CryptoPP@@` | 2 |
| 27 | `.?AV?$SourceTemplate@VStringStore@CryptoPP@@@CryptoPP@@` | 2 |
| 28 | `.?AVStringSource@CryptoPP@@` | 2 |
| 29 | `.?AVX054PublicKey@CryptoPP@@` | 2 |
| 30 | `.?AV?$HMAC@VSHA6@CryptoPP@@@CryptoPP@@` | 2 |

## Full vtable→class table (slot-count sorted desc)

| vtable VA | slots | COL VA | TD VA | TD section | decoded class name | raw (Caesar-encoded) name |
|---|---:|---|---|---|---|---|
| `0x1804829B0` | 70 | `0x180494A20` | `0x1804E3560` | .data | `.?AUReturnVisitor@Compiler@Luau@@` | `.?AUWjyzwsAnxnytw@Htrunqjw@Qzfz@@` |
| `0x180481AA0` | 66 | `0x180494798` | `0x1804E3408` | .data | `.?AUBuiltinVisitor@Compile@Luau@@` | `.?AUGznqynsAnxnytw@Htrunqj@Qzfz@@` |
| `0x180481CB8` | 66 | `0x180494770` | `0x1804E33E0` | .data | `.?AVAstVisitor@Luau@@` | `.?AVFxyAnxnytw@Qzfz@@` |
| `0x180481F20` | 66 | `0x180494B30` | `0x1804E3598` | .data | `.?AUConstUpvalueVisitor@Compiler@Luau@@` | `.?AUHtsxyZuafqzjAnxnytw@Htrunqjw@Qzfz@@` |
| `0x180482138` | 66 | `0x180494800` | `0x1804E3530` | .data | `.?AUFenvVisitor@Compiler@Luau@@` | `.?AUKjsaAnxnytw@Htrunqjw@Qzfz@@` |
| `0x180482350` | 66 | `0x180494B08` | `0x1804E34F8` | .data | `.?AUClassVisitor@Compiler@Luau@@` | `.?AUHqfxxAnxnytw@Htrunqjw@Qzfz@@` |
| `0x180482580` | 66 | `0x180494A60` | `0x1804E3480` | .data | `.?AUFindRegisterUseByLocal@Compiler@Luau@@` | `.?AUKnsiWjlnxyjwZxjGdQthfq@Htrunqjw@Qzfz@@` |
| `0x180482798` | 66 | `0x1804947D8` | `0x1804E35D0` | .data | `.?AUVisitor@?6??resolveAssignConflicts@Compiler@Luau@@QEAAXPEAVAstStat@8@AEAV?$vector@UAssignment@Compiler@Luau@` | `.?AUAnxnytw@?6??wjxtqajFxxnlsHtskqnhyx@Htrunqjw@Qzfz@@VJFFCUJFAFxyXyfy@8@FJFA?$ajhytw@ZFxxnlsrjsy@Htrunqjw@Qzfz@` |
| `0x180482BE8` | 66 | `0x180494BF0` | `0x1804E3440` | .data | `.?AUUndefinedLocalVisitor@Compiler@Luau@@` | `.?AUZsijknsjiQthfqAnxnytw@Htrunqjw@Qzfz@@` |
| `0x180482E00` | 66 | `0x1804949B0` | `0x1804E34C0` | .data | `.?AUFunctionVisitor@Compiler@Luau@@` | `.?AUKzshyntsAnxnytw@Htrunqjw@Qzfz@@` |
| `0x180483018` | 66 | `0x180494C40` | `0x1804E36B0` | .data | `.?AUConstantVisitor@Compile@Luau@@` | `.?FZHtsxyfsyAnxnytw@Htrunqj@Qzfz@@` |
| `0x180483230` | 66 | `0x180494CC0` | `0x1804E36E8` | .data | `.?AUTableMutationTracker@Compile@Luau@@` | `.?AUYfgqjRzyfyntsYwfhpjw@Htrunqj@Qzfz@@` |
| `0x180483448` | 66 | `0x180494D98` | `0x1804E3720` | .data | `.?AUCostVisitor@Compile@Luau@@` | `.?AUHtxyAnxnytw@Htrunqj@Qzfz@@` |
| `0x180483660` | 66 | `0x180494E00` | `0x1804E3750` | .data | `.?AUShapeVisitor@Compile@Luau@@` | `.?AUXmfujAnxnytw@Htrunqj@Qzfz@@` |
| `0x180483888` | 66 | `0x180494E68` | `0x1804E3780` | .data | `.?AUTypeMapVisitor@Luau@@` | `.?AUYdujRfuAnxnytw@Qzfz@@` |
| `0x180483AA0` | 66 | `0x180494EF0` | `0x1804E37B0` | .data | `.?AUValueVisitor@Compile@Luau@@` | `.?AUAfqzjAnxnytw@Htrunqj@Qzfz@@` |
| `0x1803F7A58` | 61 | `0x1804958D8` | `0x1804E5AD0` | .data | `.?AVFilterWithBufferedInput@CryptoPP@@` | `.?AVKnqyjwBnymGzkkjwjiNsuzy@HwduytUU@@` |
| `0x1803F7C68` | 61 | `0x18049E260` | `0x1804E7C10` | .data | `.?AVStreamTransformationFilter@CryptoPP@@` | `.?AVXywjfrYwfsxktwrfyntsKnqyjw@HwduytUU@@` |
| `0x1803F7EA0` | 61 | `0x180490388` | `0x1804E1928` | .data | `.?AVHashVerificationFilter@CryptoPP@@` | `.?AVMfxmAjwnknhfyntsKnqyjw@HwduytUU@@` |
| `0x1803F80E8` | 61 | `0x180490160` | `0x1804E18A8` | .data | `.?AVAuthenticatedEncryptionFilter@CryptoPP@@` | `.?AVFzymjsynhfyjiJshwduyntsKnqyjw@HwduytUU@@` |
| `0x1803F8308` | 61 | `0x180490278` | `0x1804E18E8` | .data | `.?AVAuthenticatedDecryptionFilter@CryptoPP@@` | `.?AVFzymjsynhfyjiIjhwduyntsKnqyjw@HwduytUU@@` |
| `0x1803F86A8` | 61 | `0x180498A08` | `0x1804E55D0` | .data | `.?AVProxyFilter@CryptoPP@@` | `.?AVUwtcdKnqyjw@HwduytUU@@` |
| `0x1804846C8` | 61 | `0x180498DA8` | `0x1804E3AF0` | .data | `.?AVPK_EncryptorFilter@CryptoPP@@` | `.?AVUP_JshwduytwKnqyjw@HwduytUU@@` |
| `0x180484958` | 61 | `0x180497C40` | `0x1804E4430` | .data | `.?AVBase19Encoder@CryptoPP@@` | `.?AVGfxj19Jshtijw@HwduytUU@@` |
| `0x180484E68` | 61 | `0x180497570` | `0x1804E5B38` | .data | `.?AVSimpleProxyFilter@CryptoPP@@` | `.?AVXnruqjUwtcdKnqyjw@HwduytUU@@` |
| `0x1804874D0` | 61 | `0x180499FC8` | `0x1804E5E50` | .data | `.?AVHexEncoder@CryptoPP@@` | `.?AVMjcJshtijw@HwduytUU@@` |
| `0x1803F61D0` | 52 | `0x180497400` | `0x1804E3920` | .data | `.?AV?$SourceTemplate@VStringStore@CryptoPP@@@CryptoPP@@` | `.?AV?$XtzwhjYjruqfyj@AXywnslXytwj@HwduytUU@@@HwduytUU@@` |
| `0x1803F6398` | 52 | `0x1804988B8` | `0x1804E5B08` | .data | `.?AVStringSource@CryptoPP@@` | `.?AVXywnslXtzwhj@HwduytUU@@` |
| `0x1803F49A8` | 49 | `0x18048F840` | `0x1804E1578` | .data | `.?AVPK_DefaultEncryptionFilter@CryptoPP@@` | `.?AVUP_IjkfzqyJshwduyntsKnqyjw@HwduytUU@@` |
| `0x1803F6DB0` | 49 | `0x180498250` | `0x1804E5578` | .data | `.?AVBaseN_Decoder@CryptoPP@@` | `.?AVGfxjS_Ijhtijw@HwduytUU@@` |
| `0x1803F6F60` | 49 | `0x18049CA08` | `0x1804E6B68` | .data | `.?AVHexDecoder@CryptoPP@@` | `.?AVMjcIjhtijw@HwduytUU@@` |
| `0x1804843E8` | 49 | `0x180497DD0` | `0x1804E4DA8` | .data | `.?AVBaseN_Encoder@CryptoPP@@` | `.?AVGfxjS_Jshtijw@HwduytUU@@` |
| `0x180485778` | 49 | `0x180498FC0` | `0x1804E3C50` | .data | `.?AVBase19Decoder@CryptoPP@@` | `.?AVGfxj19Ijhtijw@HwduytUU@@` |
| `0x1803F3E00` | 48 | `0x18048F148` | `0x1804E1450` | .data | `.?AVHashFilter@CryptoPP@@` | `.?AVMfxmKnqyjw@HwduytUU@@` |
| `0x180484CA0` | 48 | `0x180496870` | `0x1804E52B8` | .data | `.?AVGrouper@CryptoPP@@` | `.?AVLwtzujw@HwduytUU@@` |
| `0x1803F36C8` | 46 | `0x18048ED00` | `0x1804E12E8` | .data | `.?AVBERGeneralDecoder@CryptoPP@@` | `.?AVGJWLjsjwfqIjhtijw@HwduytUU@@` |
| `0x1803F39F0` | 46 | `0x18048EF90` | `0x1804E13E0` | .data | `.?AVBERSequenceDecoder@CryptoPP@@` | `.?AVGJWXjvzjshjIjhtijw@HwduytUU@@` |
| `0x1803F6038` | 46 | `0x180495C40` | `0x1804E4498` | .data | `.?AVStringStore@CryptoPP@@` | `.?AVXywnslXytwj@HwduytUU@@` |
| `0x1803F3528` | 45 | `0x18048EBC0` | `0x1804E1290` | .data | `.?AVWalker@ByteQueue@CryptoPP@@` | `.?FABfqpjw@GdyjVzjzj@HwduytUU@@` |
| `0x1803F3860` | 45 | `0x18048EDD8` | `0x1804E1320` | .data | `.?AVDERGeneralEncoder@CryptoPP@@` | `.?AVIJWLjsjwfqJshtijw@HwduytUU@@` |
| `0x1803F3B88` | 45 | `0x18048F070` | `0x1804E1418` | .data | `.?AVDERSequenceEncoder@CryptoPP@@` | `.?AVIJWXjvzjshjJshtijw@HwduytUU@@` |
| `0x1803F3FB8` | 45 | `0x18048F280` | `0x1804E1480` | .data | `.?AVArraySink@CryptoPP@@` | `.?AVFwwfdXnsp@HwduytUU@@` |
| `0x1803F4148` | 45 | `0x18048F350` | `0x1804E14B0` | .data | `.?AVArrayXorSink@CryptoPP@@` | `.?AVFwwfdCtwXnsp@HwduytUU@@` |
| `0x1803F44B0` | 45 | `0x18048F658` | `0x1804E1518` | .data | `.?AVBitBucket@CryptoPP@@` | `.?AVGnyGzhpjy@HwduytUU@@` |
| `0x1803F5EA8` | 45 | `0x1804977C8` | `0x1804E4CF0` | .data | `.?AV?$StringSinkTemplate@V?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@7@@std@@@CryptoPP@@` | `.?AV?$XywnslXnspYjruqfyj@A?$gfxnh_xywnsl@IZ?$hmfw_ywfnyx@I@xyi@@A?$fqqthfytw@I@7@@xyi@@@HwduytUU@@` |
| `0x1803F8518` | 45 | `0x1804905E8` | `0x1804E1A00` | .data | `.?AVOutputProxy@CryptoPP@@` | `.?AVTzyuzyUwtcd@HwduytUU@@` |
| `0x1803F9570` | 45 | `0x180490960` | `0x1804E1358` | .data | `.?AVByteQueue@CryptoPP@@` | `.?AVGdyjVzjzj@HwduytUU@@` |
| `0x1803F9860` | 45 | `0x1804909B0` | `0x1804E1B20` | .data | `.?AVMessageQueue@CryptoPP@@` | `.?AVRjxxfljVzjzj@HwduytUU@@` |
| `0x180483F80` | 33 | `0x1804965F0` | `0x1804E4CA0` | .data | `.?AV?$GCM_Final@VRijndael@CryptoPP@@$5A@$55@CryptoPP@@` | `.?AV?$LHR_Knsfq@AWnosifjq@HwduytUU@@$5F@$55@HwduytUU@@` |
| `0x180485638` | 33 | `0x180497F20` | `0x1804E5450` | .data | `.?AV?$GCM_Final@VRijndael@CryptoPP@@$5A@$5A@@CryptoPP@@` | `.?AV?$LHR_Knsfq@AWnosifjq@HwduytUU@@$5F@$5F@@HwduytUU@@` |
| `0x1803F5CE8` | 27 | `0x18048FA98` | `0x1804E1678` | .data | `.?AVModularArithmetic@CryptoPP@@` | `.?AVRtizqfwFwnymrjynh@HwduytUU@@` |
| `0x1803F5DC8` | 27 | `0x18048FBC8` | `0x1804E1748` | .data | `.?AVMontgomeryRepresentation@CryptoPP@@` | `.?AVRtsyltrjwdWjuwjxjsyfynts@HwduytUU@@` |
| `0x1803F7378` | 26 | `0x18048FFB0` | `0x1804E1860` | .data | `.?AV?$EuclideanDomainOf@VInteger@CryptoPP@@@CryptoPP@@` | `.?AV?$JzhqnijfsItrfnsTk@ANsyjljw@HwduytUU@@@HwduytUU@@` |
| `0x1803F6628` | 25 | `0x18049AF00` | `0x1804E8040` | .data | `.?AVSHA6@CryptoPP@@` | `.?AVXMF6@HwduytUU@@` |
| `0x1803F66F8` | 25 | `0x180499A98` | `0x1804E4968` | .data | `.?AVSHA701@CryptoPP@@` | `.?AVXMF701@HwduytUU@@` |
| `0x1804876C0` | 25 | `0x180499ED0` | `0x1804E5E80` | .data | `.?AVSHA839@CryptoPP@@` | `.?AVXMF839@HwduytUU@@` |
| `0x180487AE8` | 25 | `0x18049CCA8` | `0x1804E70F8` | .data | `.?AVSHA067@CryptoPP@@` | `.?AVXMF067@HwduytUU@@` |
| `0x180488490` | 25 | `0x18049BDD8` | `0x1804E83B8` | .data | `.?AVSHA779@CryptoPP@@` | `.?AVXMF779@HwduytUU@@` |
| `0x180488B38` | 25 | `0x18049B4A8` | `0x1804E76A8` | .data | `.?AVMD0@Weak6@CryptoPP@@` | `.?AVRI0@Bjfp6@HwduytUU@@` |
| `0x1803F5520` | 20 | `0x1804968C0` | `0x1804E5360` | .data | `.?AV?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@V?$AbstractPolicyHolder@UAdditiveCipherAbs` | `.?AV?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$FiinynajHnumjwYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@ZFiinynajHnumjwFgx` |
| `0x1803F5728` | 20 | `0x180497318` | `0x1804E4850` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@V?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@A?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$FiinynajHnumjwYjruqfyj@` |
| `0x1803F9DA8` | 20 | `0x18049D6B8` | `0x1804E80B0` | .data | `.?AV?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$CFB_EncryptionTemplate@V?$AbstractPolicyHolder@VCFB_CipherAbstrac` | `.?AV?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$HKG_JshwduyntsYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@AHKG_HnumjwFgxywfh` |
| `0x180484228` | 20 | `0x1804982C8` | `0x1804E4270` | .data | `.?AVGCTR@GCM_Base@CryptoPP@@` | `.?AVLHYW@LHR_Gfxj@HwduytUU@@` |
| `0x180487BB8` | 20 | `0x18049D730` | `0x1804E7C50` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@V?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$CFB_EncryptionTemplate@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@A?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$HKG_JshwduyntsYjruqfyj@` |
| `0x180488600` | 20 | `0x18049B8A8` | `0x1804E7300` | .data | `.?AV?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$CFB_DecryptionTemplate@V?$AbstractPolicyHolder@VCFB_CipherAbstrac` | `.?AV?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$HKG_IjhwduyntsYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@AHKG_HnumjwFgxywfh` |
| `0x1804887D0` | 20 | `0x18049D770` | `0x1804E84D0` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@V?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$CFB_DecryptionTemplate@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@A?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$HKG_IjhwduyntsYjruqfyj@` |
| `0x1803F6850` | 19 | `0x18049CB58` | `0x1804E6B98` | .data | `.?AV?$HMAC@VSHA6@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF6@HwduytUU@@@HwduytUU@@` |
| `0x1803F6978` | 19 | `0x18049DCD8` | `0x1804E7868` | .data | `.?AV?$HMAC@VSHA779@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF779@HwduytUU@@@HwduytUU@@` |
| `0x1803F6AA0` | 19 | `0x18049C648` | `0x1804E7120` | .data | `.?AV?$HMAC@VSHA701@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF701@HwduytUU@@@HwduytUU@@` |
| `0x1803F6BC8` | 19 | `0x18049C188` | `0x1804E6FD8` | .data | `.?AV?$HMAC@VSHA839@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF839@HwduytUU@@@HwduytUU@@` |
| `0x1803F6CF0` | 19 | `0x18049BC20` | `0x1804E7248` | .data | `.?AV?$HMAC@VSHA067@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF067@HwduytUU@@@HwduytUU@@` |
| `0x180484118` | 19 | `0x180495F40` | `0x1804E5450` | .data | `.?AV?$GCM_Final@VRijndael@CryptoPP@@$5A@$5A@@CryptoPP@@` | `.?AV?$LHR_Knsfq@AWnosifjq@HwduytUU@@$5F@$5F@@HwduytUU@@` |
| `0x1804848B8` | 19 | `0x1804997F8` | `0x1804E4CA0` | .data | `.?AV?$GCM_Final@VRijndael@CryptoPP@@$5A@$55@CryptoPP@@` | `.?AV?$LHR_Knsfq@AWnosifjq@HwduytUU@@$5F@$55@HwduytUU@@` |
| `0x180487828` | 19 | `0x18049B788` | `0x1804E72B8` | .data | `.?AV?$HMAC@VMD0@Weak6@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@ARI0@Bjfp6@HwduytUU@@@HwduytUU@@` |
| `0x180487A48` | 19 | `0x18049E328` | `0x1804E7EB0` | .data | `.?AVSHA8_839@CryptoPP@@` | `.?AVXMF8_839@HwduytUU@@` |
| `0x180487C60` | 19 | `0x18049C3C8` | `0x1804E8B58` | .data | `.?AVSHA8_701@CryptoPP@@` | `.?AVXMF8_701@HwduytUU@@` |
| `0x180487DE0` | 19 | `0x18049C320` | `0x1804E8698` | .data | `.?AV?$HMAC@VSHA8_779@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF8_779@HwduytUU@@@HwduytUU@@` |
| `0x180487F78` | 19 | `0x18049E238` | `0x1804E6CA0` | .data | `.?AV?$HMAC@VSHA8_701@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF8_701@HwduytUU@@@HwduytUU@@` |
| `0x180488018` | 19 | `0x18049D8C0` | `0x1804E8658` | .data | `.?AV?$HMAC@VSHA8_839@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF8_839@HwduytUU@@@HwduytUU@@` |
| `0x1804881C0` | 19 | `0x18049AA20` | `0x1804E8958` | .data | `.?AVSHA8@CryptoPP@@` | `.?AVXMF8@HwduytUU@@` |
| `0x1804882C8` | 19 | `0x18049C5C0` | `0x1804E68E0` | .data | `.?AV?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@V?$AbstractPolicyHolder@UAdditiveCipherAbs` | `.?AV?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$FiinynajHnumjwYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@ZFiinynajHnumjwFgx` |
| `0x1804883F0` | 19 | `0x18049AE80` | `0x1804E8068` | .data | `.?AV?$HMAC@VSHA8_067@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF8_067@HwduytUU@@@HwduytUU@@` |
| `0x180488560` | 19 | `0x18049B8D0` | `0x1804E7958` | .data | `.?AVSHA8_779@CryptoPP@@` | `.?AVXMF8_779@HwduytUU@@` |
| `0x1804886A8` | 19 | `0x18049E350` | `0x1804E81C0` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@V?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@A?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$FiinynajHnumjwYjruqfyj@` |
| `0x180488A98` | 19 | `0x18049D290` | `0x1804E6AA0` | .data | `.?AVSHA8_067@CryptoPP@@` | `.?AVXMF8_067@HwduytUU@@` |
| `0x1803F5930` | 17 | `0x18049DEF0` | `0x1804E6680` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@VECB_OneWay@CryptoPP@@@CryptoPP@@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@AJHG_TsjBfd@HwduytUU@@@HwduytUU@@` |
| `0x1803F5A48` | 17 | `0x18049D0D0` | `0x1804E7F60` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@VCBC_Encryption@CryptoPP@@@CryptoPP@@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@AHGH_Jshwduynts@HwduytUU@@@HwduytUU@@` |
| `0x1803F5B60` | 17 | `0x18049C548` | `0x1804E6790` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@VCBC_Decryption@CryptoPP@@@CryptoPP@@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@AHGH_Ijhwduynts@HwduytUU@@@HwduytUU@@` |
| `0x1803F55C8` | 16 | `0x180495BF0` | `0x1804E5360` | .data | `.?AV?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@V?$AbstractPolicyHolder@UAdditiveCipherAbs` | `.?AV?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$FiinynajHnumjwYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@ZFiinynajHnumjwFgx` |
| `0x1803F57D0` | 16 | `0x180495C18` | `0x1804E4850` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@V?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@A?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$FiinynajHnumjwYjruqfyj@` |
| `0x1803F59C0` | 16 | `0x18049A618` | `0x1804E6680` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@VECB_OneWay@CryptoPP@@@CryptoPP@@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@AJHG_TsjBfd@HwduytUU@@@HwduytUU@@` |
| `0x1803F5AD8` | 16 | `0x18049D1A0` | `0x1804E7F60` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@VCBC_Encryption@CryptoPP@@@CryptoPP@@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@AHGH_Jshwduynts@HwduytUU@@@HwduytUU@@` |
| `0x1803F5BF0` | 16 | `0x18049CF20` | `0x1804E6790` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@VCBC_Decryption@CryptoPP@@@CryptoPP@@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@AHGH_Ijhwduynts@HwduytUU@@@HwduytUU@@` |
| `0x1803F67C8` | 16 | `0x18049AB70` | `0x1804E6B98` | .data | `.?AV?$HMAC@VSHA6@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF6@HwduytUU@@@HwduytUU@@` |
| `0x1803F68F0` | 16 | `0x18049CE68` | `0x1804E7868` | .data | `.?AV?$HMAC@VSHA779@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF779@HwduytUU@@@HwduytUU@@` |
| `0x1803F6A18` | 16 | `0x18049D810` | `0x1804E7120` | .data | `.?AV?$HMAC@VSHA701@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF701@HwduytUU@@@HwduytUU@@` |
| `0x1803F6B40` | 16 | `0x18049ABC0` | `0x1804E6FD8` | .data | `.?AV?$HMAC@VSHA839@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF839@HwduytUU@@@HwduytUU@@` |
| `0x1803F6C68` | 16 | `0x18049CA88` | `0x1804E7248` | .data | `.?AV?$HMAC@VSHA067@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF067@HwduytUU@@@HwduytUU@@` |
| `0x1803F9E50` | 16 | `0x18049BBA8` | `0x1804E80B0` | .data | `.?AV?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$CFB_EncryptionTemplate@V?$AbstractPolicyHolder@VCFB_CipherAbstrac` | `.?AV?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$HKG_JshwduyntsYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@AHKG_HnumjwFgxywfh` |
| `0x180484090` | 16 | `0x180497AB8` | `0x1804E4270` | .data | `.?AVGCTR@GCM_Base@CryptoPP@@` | `.?AVLHYW@LHR_Gfxj@HwduytUU@@` |
| `0x1804842F0` | 16 | `0x180499470` | `0x1804E5450` | .data | `.?AV?$GCM_Final@VRijndael@CryptoPP@@$5A@$5A@@CryptoPP@@` | `.?AV?$LHR_Knsfq@AWnosifjq@HwduytUU@@$5F@$5F@@HwduytUU@@` |
| `0x180485BE8` | 16 | `0x180499900` | `0x1804E4CA0` | .data | `.?AV?$GCM_Final@VRijndael@CryptoPP@@$5A@$55@CryptoPP@@` | `.?AV?$LHR_Knsfq@AWnosifjq@HwduytUU@@$5F@$55@HwduytUU@@` |
| `0x1804878C8` | 16 | `0x18049DBD0` | `0x1804E84D0` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@V?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$CFB_DecryptionTemplate@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@A?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$HKG_IjhwduyntsYjruqfyj@` |
| `0x180487950` | 16 | `0x18049CEA8` | `0x1804E68E0` | .data | `.?AV?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@V?$AbstractPolicyHolder@UAdditiveCipherAbs` | `.?AV?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$FiinynajHnumjwYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@ZFiinynajHnumjwFgx` |
| `0x180487D58` | 16 | `0x18049C8B8` | `0x1804E8068` | .data | `.?AV?$HMAC@VSHA8_067@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF8_067@HwduytUU@@@HwduytUU@@` |
| `0x180487E80` | 16 | `0x18049A500` | `0x1804E8698` | .data | `.?AV?$HMAC@VSHA8_779@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF8_779@HwduytUU@@@HwduytUU@@` |
| `0x180488138` | 16 | `0x18049B468` | `0x1804E7300` | .data | `.?AV?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$CFB_DecryptionTemplate@V?$AbstractPolicyHolder@VCFB_CipherAbstrac` | `.?AV?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$HKG_IjhwduyntsYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@AHKG_HnumjwFgxywfh` |
| `0x180488368` | 16 | `0x18049C3F0` | `0x1804E72B8` | .data | `.?AV?$HMAC@VMD0@Weak6@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@ARI0@Bjfp6@HwduytUU@@@HwduytUU@@` |
| `0x180488748` | 16 | `0x18049E2B0` | `0x1804E6CA0` | .data | `.?AV?$HMAC@VSHA8_701@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF8_701@HwduytUU@@@HwduytUU@@` |
| `0x180488878` | 16 | `0x18049DFC8` | `0x1804E8658` | .data | `.?AV?$HMAC@VSHA8_839@CryptoPP@@@CryptoPP@@` | `.?AV?$MRFH@AXMF8_839@HwduytUU@@@HwduytUU@@` |
| `0x1804889B8` | 16 | `0x18049ADF0` | `0x1804E7C50` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@V?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$CFB_EncryptionTemplate@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@A?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$HKG_JshwduyntsYjruqfyj@` |
| `0x180488C70` | 16 | `0x18049CB00` | `0x1804E81C0` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@V?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@A?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$FiinynajHnumjwYjruqfyj@` |
| `0x1803F3D18` | 15 | `0x180491A98` | `0x1804E2060` | .data | `.?AV?$basic_stringbuf@DU?$char_traits@D@std@@V?$allocator@D@7@@std@@` | `.?AV?$gfxnh_xywnslgzk@IZ?$hmfw_ywfnyx@I@xyi@@A?$fqqthfytw@I@7@@xyi@@` |
| `0x1803F7180` | 15 | `0x180495E38` | `0x1804E3D10` | .data | `.?AV?$BlockCipherFinal@$5A@VEnc@Rijndael@CryptoPP@@@CryptoPP@@` | `.?AV?$GqthpHnumjwKnsfq@$5F@AJsh@Wnosifjq@HwduytUU@@@HwduytUU@@` |
| `0x18047FA40` | 15 | `0x180491D70` | `0x1804E22E0` | .data | `.?AV?$basic_filebuf@DU?$char_traits@D@std@@@std@@` | `.?AV?$gfxnh_knqjgzk@IZ?$hmfw_ywfnyx@I@xyi@@@xyi@@` |
| `0x18047FE08` | 15 | `0x180492130` | `0x1804E2490` | .data | `.?AV?$ctype@E@std@@` | `.?AV?$hyduj@J@xyi@@` |
| `0x1804880B8` | 15 | `0x18049B760` | `0x1804E73E0` | .data | `.?AV?$BlockCipherFinal@$55VDec@Rijndael@CryptoPP@@@CryptoPP@@` | `.?AV?$GqthpHnumjwKnsfq@$55AIjh@Wnosifjq@HwduytUU@@@HwduytUU@@` |
| `0x1803F5650` | 13 | `0x180499278` | `0x1804E5360` | .data | `.?AV?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@V?$AbstractPolicyHolder@UAdditiveCipherAbs` | `.?AV?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$FiinynajHnumjwYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@ZFiinynajHnumjwFgx` |
| `0x1803F5858` | 13 | `0x180495F18` | `0x1804E4850` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@V?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@A?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$FiinynajHnumjwYjruqfyj@` |
| `0x1803F5C78` | 13 | `0x18048FC58` | `0x1804E1780` | .data | `.?AVMultiplicativeGroupT@?$AbstractRing@VInteger@CryptoPP@@@CryptoPP@@` | `.?AVRzqynuqnhfynajLwtzuY@?$FgxywfhyWnsl@ANsyjljw@HwduytUU@@@HwduytUU@@` |
| `0x180484378` | 13 | `0x180498128` | `0x1804E4270` | .data | `.?AVGCTR@GCM_Base@CryptoPP@@` | `.?AVLHYW@LHR_Gfxj@HwduytUU@@` |
| `0x1804879D8` | 13 | `0x18049D538` | `0x1804E68E0` | .data | `.?AV?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@V?$AbstractPolicyHolder@UAdditiveCipherAbs` | `.?AV?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$FiinynajHnumjwYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@ZFiinynajHnumjwFgx` |
| `0x180487F08` | 13 | `0x18049C1B0` | `0x1804E81C0` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@V?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@A?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$FiinynajHnumjwYjruqfyj@` |
| `0x1803F4890` | 12 | `0x18048F7B0` | `0x1804E1548` | .data | `.?AVClassNullRNG@CryptoPP@@` | `.?AVHqfxxSzqqWSL@HwduytUU@@` |
| `0x1803F56C0` | 12 | `0x180496A28` | `0x1804E5360` | .data | `.?AV?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@V?$AbstractPolicyHolder@UAdditiveCipherAbs` | `.?AV?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$FiinynajHnumjwYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@ZFiinynajHnumjwFgx` |
| `0x1803F58C8` | 12 | `0x180497F70` | `0x1804E4850` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@V?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@A?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$FiinynajHnumjwYjruqfyj@` |
| `0x180484C10` | 12 | `0x1804973D8` | `0x1804E5128` | .data | `.?AVStdRandomDeviceRNG@@` | `.?AVXyiWfsitrIjanhjWSL@@` |
| `0x180485B60` | 12 | `0x180496898` | `0x1804E4270` | .data | `.?AVGCTR@GCM_Base@CryptoPP@@` | `.?AVLHYW@LHR_Gfxj@HwduytUU@@` |
| `0x180488260` | 12 | `0x18049A490` | `0x1804E68E0` | .data | `.?AV?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@V?$AbstractPolicyHolder@UAdditiveCipherAbs` | `.?AV?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$FiinynajHnumjwYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@ZFiinynajHnumjwFgx` |
| `0x180488C08` | 12 | `0x18049B738` | `0x1804E81C0` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@V?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$AdditiveCipherTemplate@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@A?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$FiinynajHnumjwYjruqfyj@` |
| `0x1803F65B0` | 11 | `0x180498EE8` | `0x1804E58F8` | .data | `.?AVX054PublicKey@CryptoPP@@` | `.?AVC054UzgqnhPjd@HwduytUU@@` |
| `0x1803F7200` | 11 | `0x180495CF8` | `0x1804E3D10` | .data | `.?AV?$BlockCipherFinal@$5A@VEnc@Rijndael@CryptoPP@@@CryptoPP@@` | `.?AV?$GqthpHnumjwKnsfq@$5F@AJsh@Wnosifjq@HwduytUU@@@HwduytUU@@` |
| `0x1803F7968` | 11 | `0x180496938` | `0x1804E52E0` | .data | `.?AVRSAFunction@CryptoPP@@` | `.?AVWXFKzshynts@HwduytUU@@` |
| `0x180488900` | 11 | `0x18049A730` | `0x1804E73E0` | .data | `.?AV?$BlockCipherFinal@$55VDec@Rijndael@CryptoPP@@@CryptoPP@@` | `.?AV?$GqthpHnumjwKnsfq@$55AIjh@Wnosifjq@HwduytUU@@@HwduytUU@@` |
| `0x1803F9ED8` | 10 | `0x18049A5F0` | `0x1804E80B0` | .data | `.?AV?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$CFB_EncryptionTemplate@V?$AbstractPolicyHolder@VCFB_CipherAbstrac` | `.?AV?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$HKG_JshwduyntsYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@AHKG_HnumjwFgxywfh` |
| `0x1804841D0` | 10 | `0x1804991F8` | `0x1804E4160` | .data | `.?AV?$TF_EncryptorImpl@U?$TF_CryptoSchemeOptions@V?$TF_ES@URSA@CryptoPP@@V?$OAEP@VSHA701@CryptoPP@@VP6818_MGF6@7` | `.?AV?$YK_JshwduytwNruq@Z?$YK_HwduytXhmjrjTuyntsx@A?$YK_JX@ZWXF@HwduytUU@@A?$TFJU@AXMF701@HwduytUU@@AU6818_RLK6@7` |
| `0x180487D00` | 10 | `0x18049DD18` | `0x1804E84D0` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@V?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$CFB_DecryptionTemplate@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@A?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$HKG_IjhwduyntsYjruqfyj@` |
| `0x180488960` | 10 | `0x18049C160` | `0x1804E7300` | .data | `.?AV?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$CFB_DecryptionTemplate@V?$AbstractPolicyHolder@VCFB_CipherAbstrac` | `.?AV?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$HKG_IjhwduyntsYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@AHKG_HnumjwFgxywfh` |
| `0x180488A40` | 10 | `0x18049AD18` | `0x1804E7C50` | .data | `.?AV?$CipherModeFinalTemplate_ExternalCipher@V?$ConcretePolicyHolder@VEmpty@CryptoPP@@V?$CFB_EncryptionTemplate@` | `.?AV?$HnumjwRtijKnsfqYjruqfyj_JcyjwsfqHnumjw@A?$HtshwjyjUtqnhdMtqijw@AJruyd@HwduytUU@@A?$HKG_JshwduyntsYjruqfyj@` |
| `0x1803F6560` | 9 | `0x180496D20` | `0x1804E58F8` | .data | `.?AVX054PublicKey@CryptoPP@@` | `.?AVC054UzgqnhPjd@HwduytUU@@` |
| `0x1803F7918` | 9 | `0x180495848` | `0x1804E52E0` | .data | `.?AVRSAFunction@CryptoPP@@` | `.?AVWXFKzshynts@HwduytUU@@` |
| `0x1803F78D0` | 8 | `0x1804996F0` | `0x1804E52E0` | .data | `.?AVRSAFunction@CryptoPP@@` | `.?AVWXFKzshynts@HwduytUU@@` |
| `0x180484680` | 8 | `0x180497F48` | `0x1804E5980` | .data | `.?AV?$OAEP@VSHA701@CryptoPP@@VP6818_MGF6@7@@CryptoPP@@` | `.?AV?$TFJU@AXMF701@HwduytUU@@AU6818_RLK6@7@@HwduytUU@@` |
| `0x180485920` | 8 | `0x180495498` | `0x1804E4160` | .data | `.?AV?$TF_EncryptorImpl@U?$TF_CryptoSchemeOptions@V?$TF_ES@URSA@CryptoPP@@V?$OAEP@VSHA701@CryptoPP@@VP6818_MGF6@7` | `.?AV?$YK_JshwduytwNruq@Z?$YK_HwduytXhmjrjTuyntsx@A?$YK_JX@ZWXF@HwduytUU@@A?$TFJU@AXMF701@HwduytUU@@AU6818_RLK6@7` |
| `0x18047FAD8` | 7 | `0x180491E20` | `0x1804E2378` | .data | `.?AVSelectInterrupt@ix@@` | `.?AVXjqjhyNsyjwwzuy@nc@@` |
| `0x18047FB18` | 7 | `0x180491E98` | `0x1804E23A8` | .data | `.?AVSelectInterruptEvent@ix@@` | `.?AVXjqjhyNsyjwwzuyJajsy@nc@@` |
| `0x180480A50` | 7 | `0x1804928D8` | `0x1804E28A8` | .data | `.?AVAstTypeSingletonBool@Luau@@` | `.?AVFxyYdujXnslqjytsGttq@Qzfz@@` |
| `0x18047F100` | 6 | `0x180491178` | `0x1804E0538` | .data | `.?AV?$collate@D@std@@` | `.?AV?$htqqfyj@I@xyi@@` |
| `0x18047F760` | 6 | `0x180491550` | `0x1804E1E60` | .data | `.?AV?$_Func_impl_no_alloc@V<lambda_6>@?6??makeCancellationRequestWithTimeout@ix@@YA?AV?$function@$$A1A_NXZ@std@@` | `.?AV?$_Kzsh_nruq_st_fqqth@A<qfrgif_6>@?6??rfpjHfshjqqfyntsWjvzjxyBnymYnrjtzy@nc@@DF?FA?$kzshynts@$$F1F_SCE@xyi@@` |
| `0x18047FB70` | 6 | `0x180491F58` | `0x1804E23D8` | .data | `.?AVSocket@ix@@` | `.?AVXthpjy@nc@@` |
| `0x18047FD88` | 6 | `0x180492050` | `0x1804E2438` | .data | `.?AVSocketMbedTLS@ix@@` | `.?AVXthpjyRgjiYQX@nc@@` |
| `0x18047FF10` | 6 | `0x180492240` | `0x1804E2510` | .data | `.?AV?$_Func_impl_no_alloc@V<lambda_6>@?6???5WebSocket@ix@@QEAA@XZ@XGAEBV?$basic_string@DU?$char_traits@D@std@@V?` | `.?AV?$_Kzsh_nruq_st_fqqth@A<qfrgif_6>@?6???5BjgXthpjy@nc@@VJFF@CE@CLFJGA?$gfxnh_xywnsl@IZ?$hmfw_ywfnyx@I@xyi@@A?` |
| `0x18047FF48` | 6 | `0x180492318` | `0x1804E26C0` | .data | `.?AV?$_Func_impl_no_alloc@V<lambda_6>@?1??run@WebSocket@ix@@QEAAXXZ@XAEBV?$basic_string@DU?$char_traits@D@std@@V` | `.?AV?$_Kzsh_nruq_st_fqqth@A<qfrgif_6>@?1??wzs@BjgXthpjy@nc@@VJFFCCE@CFJGA?$gfxnh_xywnsl@IZ?$hmfw_ywfnyx@I@xyi@@A` |
| `0x180481A40` | 6 | `0x180494660` | `0x1804E33B0` | .data | `.?AVBytecodeBuilder@Luau@@` | `.?AVGdyjhtijGznqijw@Qzfz@@` |
| `0x180483EB8` | 6 | `0x180495088` | `0x1804E3848` | .data | `.?AV_Generic_error_category@std@@` | `.?AV_Generic_error_category@std@@` |
| `0x180483F30` | 6 | `0x180495010` | `0x1804E3810` | .data | `.?AV_System_error_category@std@@` | `.?AV_System_error_category@std@@` |
| `0x180485B28` | 6 | `0x180498558` | `0x1804E5720` | .data | `.?AV?$_Func_impl_no_alloc@P1AXAEBV?$unique_ptr@UWebSocketMessage@ix@@U?$default_delete@UWebSocketMessage@ix@@@st` | `.?AV?$_Kzsh_nruq_st_fqqth@U1FCFJGA?$zsnvzj_uyw@ZBjgXthpjyRjxxflj@nc@@Z?$ijkfzqy_ijqjyj@ZBjgXthpjyRjxxflj@nc@@@xy` |
| `0x1804877B0` | 6 | `0x18049A2A8` | `0x1804E5F10` | .data | `.?AV?$_Func_impl_no_alloc@V<lambda_9>@?6???R<lambda_6>@?6??rconsoleinput@@YAHPEAUlua_State@@@Z@QEBA@XZ@HPEAU9@PE` | `.?AV?$_Kzsh_nruq_st_fqqth@A<qfrgif_9>@?6???W<qfrgif_6>@?6??whtsxtqjnsuzy@@DFMUJFZqzf_Xyfyj@@@E@VJGF@CE@MUJFZ9@UJ` |
| `0x180488D08` | 6 | `0x18049E6E8` | `0x1804E8CA0` | .data | `.?AV?$_Func_impl_no_alloc@V<lambda_0>@?6???R<lambda_7>@?6??decompile@@YAHPEAUlua_State@@@Z@QEBA@XZ@HPEAU9@PEAH@s` | `.?AV?$_Kzsh_nruq_st_fqqth@A<qfrgif_0>@?6???W<qfrgif_7>@?6??ijhtrunqj@@DFMUJFZqzf_Xyfyj@@@E@VJGF@CE@MUJFZ9@UJFM@x` |
| `0x1804890B8` | 6 | `0x18049F148` | `0x1804E91A0` | .data | `.?AV?$_Func_impl_no_alloc@V<lambda_1>@?6???R<lambda_73>@?6??request@@YAHPEAUlua_State@@@Z@QEBA@XZ@HPEAU9@PEAH@st` | `.?AV?$_Kzsh_nruq_st_fqqth@A<qfrgif_1>@?6???W<qfrgif_73>@?6??wjvzjxy@@DFMUJFZqzf_Xyfyj@@@E@VJGF@CE@MUJFZ9@UJFM@xy` |
| `0x180489108` | 6 | `0x18049F2F8` | `0x1804E92C0` | .data | `.?AV?$_Func_impl_no_alloc@V<lambda_6>@?6???R6?6??messagebox@@YAHPEAUlua_State@@@Z@QEBA@XZ@HPEAU8@PEAH@std@@` | `.?AV?$_Kzsh_nruq_st_fqqth@A<qfrgif_6>@?6???W6?6??rjxxfljgtc@@DFMUJFZqzf_Xyfyj@@@E@VJGF@CE@MUJFZ8@UJFM@xyi@@` |
| `0x180489158` | 6 | `0x18049F270` | `0x1804E9230` | .data | `.?AV?$_Func_impl_no_alloc@V<lambda_7>@?6???R<lambda_66>@?6??HttpGet@MiscFuncs@@YAHPEAUlua_State@@@Z@QEBA@XZ@HPEA` | `.?AV?$_Kzsh_nruq_st_fqqth@A<qfrgif_7>@?6???W<qfrgif_66>@?6??MyyuLjy@RnxhKzshx@@DFMUJFZqzf_Xyfyj@@@E@VJGF@CE@MUJF` |
| `0x180489198` | 6 | `0x18049F470` | `0x1804E9450` | .data | `.?AV?$_Func_impl_no_alloc@V<lambda_7>@?P@???R<lambda_6>@?6??Connect@WrappedWebSocket@@QEAA_NV?$basic_string@DU?$` | `.?AV?$_Kzsh_nruq_st_fqqth@A<qfrgif_7>@?U@???W<qfrgif_6>@?6??Htssjhy@BwfuujiBjgXthpjy@@VJFF_SA?$gfxnh_xywnsl@IZ?$` |
| `0x1804891D0` | 6 | `0x18049F4C8` | `0x1804E9570` | .data | `.?AV?$_Func_impl_no_alloc@V<lambda_6>@?6??Connect@WrappedWebSocket@@QEAA_NV?$basic_string@DU?$char_traits@D@std@` | `.?AV?$_Kzsh_nruq_st_fqqth@A<qfrgif_6>@?6??Htssjhy@BwfuujiBjgXthpjy@@VJFF_SA?$gfxnh_xywnsl@IZ?$hmfw_ywfnyx@I@xyi@` |
| `0x180489208` | 6 | `0x18049F3B0` | `0x1804E9340` | .data | `.?AV?$_Func_impl_no_alloc@V<lambda_6>@?2???R6?6??Connect@WrappedWebSocket@@QEAA_NV?$basic_string@DU?$char_traits` | `.?AV?$_Kzsh_nruq_st_fqqth@A<qfrgif_6>@?2???W6?6??Htssjhy@BwfuujiBjgXthpjy@@VJFF_SA?$gfxnh_xywnsl@IZ?$hmfw_ywfnyx` |
| `0x180489BB0` | 6 | `0x18049F5D8` | `0x1804E96E0` | .data | `.?AV?$_Func_impl_no_alloc@V<lambda_6>@?6??SetGameMenuOpen@@YAX_N@Z@X$$V@std@@` | `.?AV?$_Kzsh_nruq_st_fqqth@A<qfrgif_6>@?6??XjyLfrjRjszTujs@@DFC_S@E@C$$A@xyi@@` |
| `0x180489BE8` | 6 | `0x18049F5B0` | `0x1804E9740` | .data | `.?AV?$_Func_impl_no_alloc@V<lambda_6>@?6??ForceDefaultCursor@@YAX_N@Z@X$$V@std@@` | `.?AV?$_Kzsh_nruq_st_fqqth@A<qfrgif_6>@?6??KtwhjIjkfzqyHzwxtw@@DFC_S@E@C$$A@xyi@@` |
| `0x18048E040` | 6 | `0x18049F6C8` | `0x1804E97B0` | .data | `.?AV?$_Func_impl_no_alloc@V<lambda_6>@?6??OnTeleport@@YAXPEAVInstance@RBX@@@Z@X$$V@std@@` | `.?AV?$_Kzsh_nruq_st_fqqth@A<qfrgif_6>@?6??TsYjqjutwy@@DFCUJFANsxyfshj@WGC@@@E@C$$A@xyi@@` |
| `0x180480450` | 5 | `0x180492FC0` | `0x1804E2A78` | .data | `.?AVAstExprConstantNil@Luau@@` | `.?AVFxyJcuwHtsxyfsySnq@Qzfz@@` |
| `0x180480480` | 5 | `0x180493080` | `0x1804E2F80` | .data | `.?AVAstExprCall@Luau@@` | `.?AVFxyJcuwHfqq@Qzfz@@` |
| `0x1804804B0` | 5 | `0x180493CC8` | `0x1804E3380` | .data | `.?AVAstTypeTypeof@Luau@@` | `.?AVFxyYdujYdujtk@Qzfz@@` |
| `0x1804804E0` | 5 | `0x180493EB8` | `0x1804E3228` | .data | `.?AVAstStatFor@Luau@@` | `.?AVFxyXyfyKtw@Qzfz@@` |
| `0x180480510` | 5 | `0x180492CC0` | `0x1804E2B90` | .data | `.?AVAstTypeReference@Luau@@` | `.?AVFxyYdujWjkjwjshj@Qzfz@@` |
| `0x180480540` | 5 | `0x180493598` | `0x1804E3300` | .data | `.?AVAstTypePackGeneric@Luau@@` | `.?AVFxyYdujUfhpLjsjwnh@Qzfz@@` |
| `0x180480570` | 5 | `0x180493F20` | `0x1804E2998` | .data | `.?AVAstExprInstantiate@Luau@@` | `.?AVFxyJcuwNsxyfsynfyj@Qzfz@@` |
| `0x1804805A0` | 5 | `0x1804941E8` | `0x1804E2BF8` | .data | `.?AVAstExprError@Luau@@` | `.?AVFxyJcuwJwwtw@Qzfz@@` |
| `0x1804805D0` | 5 | `0x180493A60` | `0x1804E3330` | .data | `.?AVAstStatLocal@Luau@@` | `.?AVFxyXyfyQthfq@Qzfz@@` |
| `0x180480600` | 5 | `0x180492B68` | `0x1804E3200` | .data | `.?AVAstTypeUnion@Luau@@` | `.?AVFxyYdujZsnts@Qzfz@@` |
| `0x180480630` | 5 | `0x180492628` | `0x1804E3130` | .data | `.?AVAstStatIf@Luau@@` | `.?AVFxyXyfyNk@Qzfz@@` |
| `0x180480660` | 5 | `0x180493F78` | `0x1804E28D8` | .data | `.?AVAstExprBinary@Luau@@` | `.?AVFxyJcuwGnsfwd@Qzfz@@` |
| `0x180480690` | 5 | `0x180494210` | `0x1804E2AA8` | .data | `.?AVAstStatError@Luau@@` | `.?AVFxyXyfyJwwtw@Qzfz@@` |
| `0x1804806C0` | 5 | `0x180493CF0` | `0x1804E3188` | .data | `.?AVAstStatBlock@Luau@@` | `.?AVFxyXyfyGqthp@Qzfz@@` |
| `0x1804806F0` | 5 | `0x180494068` | `0x1804E2B00` | .data | `.?AVAstStatDeclareExternType@Luau@@` | `.?AVFxyXyfyIjhqfwjJcyjwsYduj@Qzfz@@` |
| `0x180480720` | 5 | `0x180493CA0` | `0x1804E2970` | .data | `.?AVAstExprGroup@Luau@@` | `.?AVFxyJcuwLwtzu@Qzfz@@` |
| `0x180480750` | 5 | `0x180492F30` | `0x1804E2908` | .data | `.?AVAstExprConstantInteger@Luau@@` | `.?AVFxyJcuwHtsxyfsyNsyjljw@Qzfz@@` |
| `0x180480780` | 5 | `0x180492458` | `0x1804E2B38` | .data | `.?AVAstTypeOptional@Luau@@` | `.?AVFxyYdujTuyntsfq@Qzfz@@` |
| `0x1804807B0` | 5 | `0x1804938B8` | `0x1804E2F50` | .data | `.?AVAstStatRepeat@Luau@@` | `.?AVFxyXyfyWjujfy@Qzfz@@` |
| `0x1804807E0` | 5 | `0x180492A10` | `0x1804E2A28` | .data | `.?AVAstStatForIn@Luau@@` | `.?AVFxyXyfyKtwNs@Qzfz@@` |
| `0x180480810` | 5 | `0x180492F58` | `0x1804E32D0` | .data | `.?AVAstExprIfElse@Luau@@` | `.?AVFxyJcuwNkJqxj@Qzfz@@` |
| `0x180480840` | 5 | `0x1804934C0` | `0x1804E2840` | .data | `.?AVAstExprConstantNumber@Luau@@` | `.?AVFxyJcuwHtsxyfsySzrgjw@Qzfz@@` |
| `0x180480870` | 5 | `0x180492E78` | `0x1804E2E70` | .data | `.?AVAstExprIndexName@Luau@@` | `.?AVFxyJcuwNsijcSfrj@Qzfz@@` |
| `0x1804808A0` | 5 | `0x1804930E8` | `0x1804E2D88` | .data | `.?AVAstTypeGroup@Luau@@` | `.?AVFxyYdujLwtzu@Qzfz@@` |
| `0x1804808D0` | 5 | `0x1804924E0` | `0x1804E2ED0` | .data | `.?AVAstExprTable@Luau@@` | `.?AVFxyJcuwYfgqj@Qzfz@@` |
| `0x180480900` | 5 | `0x180492650` | `0x1804E2D28` | .data | `.?AVAstExprInterpString@Luau@@` | `.?AVFxyJcuwNsyjwuXywnsl@Qzfz@@` |
| `0x180480930` | 5 | `0x1804942B0` | `0x1804E2A50` | .data | `.?AVAstTypeError@Luau@@` | `.?AVFxyYdujJwwtw@Qzfz@@` |
| `0x180480960` | 5 | `0x180494560` | `0x1804E2EA0` | .data | `.?AVAstStatFunction@Luau@@` | `.?AVFxyXyfyKzshynts@Qzfz@@` |
| `0x180480990` | 5 | `0x180492928` | `0x1804E2CF8` | .data | `.?AVAstStatReturn@Luau@@` | `.?AVFxyXyfyWjyzws@Qzfz@@` |
| `0x1804809C0` | 5 | `0x180492430` | `0x1804E2D58` | .data | `.?AVAstExprGlobal@Luau@@` | `.?AVFxyJcuwLqtgfq@Qzfz@@` |
| `0x1804809F0` | 5 | `0x180492B00` | `0x1804E31B0` | .data | `.?AVAstStatWhile@Luau@@` | `.?AVFxyXyfyBmnqj@Qzfz@@` |
| `0x180480A20` | 5 | `0x180493AF8` | `0x1804E31D8` | .data | `.?AVAstStatClass@Luau@@` | `.?AVFxyXyfyHqfxx@Qzfz@@` |
| `0x180480A90` | 5 | `0x180493DF0` | `0x1804E3250` | .data | `.?AVAstStatContinue@Luau@@` | `.?AVFxyXyfyHtsynszj@Qzfz@@` |
| `0x180480AC0` | 5 | `0x180493728` | `0x1804E2878` | .data | `.?AVAstStatLocalFunction@Luau@@` | `.?AVFxyXyfyQthfqKzshynts@Qzfz@@` |
| `0x180480AF0` | 5 | `0x180493A38` | `0x1804E2E40` | .data | `.?AVAstStatTypeAlias@Luau@@` | `.?AVFxyXyfyYdujFqnfx@Qzfz@@` |
| `0x180480B20` | 5 | `0x180492AD8` | `0x1804E2C78` | .data | `.?AVAstExprFunction@Luau@@` | `.?AVFxyJcuwKzshynts@Qzfz@@` |
| `0x180480B50` | 5 | `0x180493D68` | `0x1804E32A8` | .data | `.?AVAstTypeTable@Luau@@` | `.?AVFxyYdujYfgqj@Qzfz@@` |
| `0x180480B80` | 5 | `0x180492EA0` | `0x1804E3068` | .data | `.?AVAstTypePackExplicit@Luau@@` | `.?AVFxyYdujUfhpJcuqnhny@Qzfz@@` |
| `0x180480BB0` | 5 | `0x180493E90` | `0x1804E3010` | .data | `.?AVAstExprLocal@Luau@@` | `.?AVFxyJcuwQthfq@Qzfz@@` |
| `0x180480BE0` | 5 | `0x180494150` | `0x1804E30F8` | .data | `.?AVAstTypeSingletonString@Luau@@` | `.?AVFxyYdujXnslqjytsXywnsl@Qzfz@@` |
| `0x180480C10` | 5 | `0x180494260` | `0x1804E2DE0` | .data | `.?AVAstExprVarargs@Luau@@` | `.?AVFxyJcuwAfwfwlx@Qzfz@@` |
| `0x180480C40` | 5 | `0x180492DD0` | `0x1804E2EF8` | .data | `.?AVAstStatTypeFunction@Luau@@` | `.?AVFxyXyfyYdujKzshynts@Qzfz@@` |
| `0x180480C70` | 5 | `0x180493010` | `0x1804E2E10` | .data | `.?AVAstStatAssign@Luau@@` | `.?AVFxyXyfyFxxnls@Qzfz@@` |
| `0x180480CA0` | 5 | `0x180494108` | `0x1804E2FA8` | .data | `.?AVAstExprConstantBool@Luau@@` | `.?AVFxyJcuwHtsxyfsyGttq@Qzfz@@` |
| `0x180480CD0` | 5 | `0x180492FE8` | `0x1804E2FD8` | .data | `.?AVAstStatCompoundAssign@Luau@@` | `.?AVFxyXyfyHtrutzsiFxxnls@Qzfz@@` |
| `0x180480D00` | 5 | `0x180494090` | `0x1804E2AD0` | .data | `.?AVAstTypePackVariadic@Luau@@` | `.?AVFxyYdujUfhpAfwnfinh@Qzfz@@` |
| `0x180480D30` | 5 | `0x180492EC8` | `0x1804E2A00` | .data | `.?AVAstExprUnary@Luau@@` | `.?AVFxyJcuwZsfwd@Qzfz@@` |
| `0x180480D60` | 5 | `0x180493038` | `0x1804E3098` | .data | `.?AVAstExprIndexExpr@Luau@@` | `.?AVFxyJcuwNsijcJcuw@Qzfz@@` |
| `0x180480D90` | 5 | `0x1804937F8` | `0x1804E30C8` | .data | `.?AVAstTypeIntersection@Luau@@` | `.?AVFxyYdujNsyjwxjhynts@Qzfz@@` |
| `0x180480DC0` | 5 | `0x1804936E8` | `0x1804E2BC0` | .data | `.?AVAstExprConstantString@Luau@@` | `.?AVFxyJcuwHtsxyfsyXywnsl@Qzfz@@` |
| `0x180480DF0` | 5 | `0x1804933D8` | `0x1804E2CD0` | .data | `.?AVAstStatBreak@Luau@@` | `.?AVFxyXyfyGwjfp@Qzfz@@` |
| `0x180480E20` | 5 | `0x180493798` | `0x1804E2C48` | .data | `.?AVAstStatDeclareGlobal@Luau@@` | `.?AVFxyXyfyIjhqfwjLqtgfq@Qzfz@@` |
| `0x180480E50` | 5 | `0x1804936C0` | `0x1804E29C8` | .data | `.?AVAstStatDeclareFunction@Luau@@` | `.?AVFxyXyfyIjhqfwjKzshynts@Qzfz@@` |
| `0x180480E80` | 5 | `0x180493BE8` | `0x1804E3038` | .data | `.?AVAstGenericTypePack@Luau@@` | `.?AVFxyLjsjwnhYdujUfhp@Qzfz@@` |
| `0x180480EB0` | 5 | `0x1804935C0` | `0x1804E2DB0` | .data | `.?AVAstTypeFunction@Luau@@` | `.?AVFxyYdujKzshynts@Qzfz@@` |
| `0x180480EE0` | 5 | `0x1804930C0` | `0x1804E3158` | .data | `.?AVAstGenericType@Luau@@` | `.?AVFxyLjsjwnhYduj@Qzfz@@` |
| `0x180480F10` | 5 | `0x1804938E0` | `0x1804E2940` | .data | `.?AVAstExprTypeAssertion@Luau@@` | `.?AVFxyJcuwYdujFxxjwynts@Qzfz@@` |
| `0x180480F40` | 5 | `0x180494400` | `0x1804E3358` | .data | `.?AVAstStatExpr@Luau@@` | `.?AVFxyXyfyJcuw@Qzfz@@` |
| `0x180480F70` | 5 | `0x180492540` | `0x1804E2C20` | .data | `.?AVAstNode@Luau@@` | `.?AVFxyStij@Qzfz@@` |
| `0x180480FA0` | 5 | `0x180493A10` | `0x1804E3280` | .data | `.?AVAstAttr@Luau@@` | `.?AVFxyFyyw@Qzfz@@` |
| `0x1803F7308` | 4 | `0x18048FDC8` | `0x1804E01B8` | .data | `.?AVInteger@CryptoPP@@` | `.?AVNsyjljw@HwduytUU@@` |
| `0x18047F7D0` | 4 | `0x1804916B0` | `0x1804E1F68` | .data | `.?AV?$_Ref_count_obj7@Vthread@std@@@std@@` | `.?AV?$_Wjk_htzsy_tgo7@Aymwjfi@xyi@@@xyi@@` |
| `0x18047F7F8` | 4 | `0x180491670` | `0x1804E1FB0` | .data | `.?AV?$_Ref_count_resource@PEAUaddrinfo@@P1AXPEAU6@@Z@std@@` | `.?AV?$_Wjk_htzsy_wjxtzwhj@UJFZfiiwnskt@@U1FCUJFZ6@@E@xyi@@` |
| `0x18047FBC8` | 4 | `0x180491FD0` | `0x1804E23F8` | .data | `.?AV?$_Ref_count_obj7@VDNSLookup@ix@@@std@@` | `.?AV?$_Wjk_htzsy_tgo7@AISXQttpzu@nc@@@xyi@@` |
| `0x180485610` | 4 | `0x180495660` | `0x1804E4160` | .data | `.?AV?$TF_EncryptorImpl@U?$TF_CryptoSchemeOptions@V?$TF_ES@URSA@CryptoPP@@V?$OAEP@VSHA701@CryptoPP@@VP6818_MGF6@7` | `.?AV?$YK_JshwduytwNruq@Z?$YK_HwduytXhmjrjTuyntsx@A?$YK_JX@ZWXF@HwduytUU@@A?$TFJU@AXMF701@HwduytUU@@AU6818_RLK6@7` |
| `0x180485968` | 4 | `0x180499880` | `0x1804E5640` | .data | `.?AV?$_Ref_count_obj7@V?$output_string_adapter@DV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@7@@std@@@d` | `.?AV?$_Wjk_htzsy_tgo7@A?$tzyuzy_xywnsl_fifuyjw@IA?$gfxnh_xywnsl@IZ?$hmfw_ywfnyx@I@xyi@@A?$fqqthfytw@I@7@@xyi@@@i` |
| `0x180488F70` | 4 | `0x18049F038` | `0x1804E90E0` | .data | `.?AV?$_Ref_count_obj7@U_Dir_enum_impl@filesystem@std@@@std@@` | `.?AV?$_Wjk_htzsy_tgo7@Z_Inw_jszr_nruq@knqjxdxyjr@xyi@@@xyi@@` |
| `0x180488FB8` | 4 | `0x18049F0E0` | `0x1804E9130` | .data | `.?AV?$_Ref_count_obj7@V?$vector@UVariant@RBX@@V?$allocator@UVariant@RBX@@@std@@@std@@@std@@` | `.?AV?$_Wjk_htzsy_tgo7@A?$ajhytw@ZAfwnfsy@WGC@@A?$fqqthfytw@ZAfwnfsy@WGC@@@xyi@@@xyi@@@xyi@@` |
| `0x180489B78` | 4 | `0x18049F530` | `0x1804E9670` | .data | `.?AV?$_Ref_count_resource@PEAVInstance@RBX@@V<lambda_85>@?GP@??Render@CExplorer@@QEAAXXZ@@std@@` | `.?AV?$_Wjk_htzsy_wjxtzwhj@UJFANsxyfshj@WGC@@A<qfrgif_85>@?LU@??Wjsijw@HJcuqtwjw@@VJFFCCE@@xyi@@` |
| `0x1803F3698` | 3 | `0x18048EC60` | `0x1804E1290` | .data | `.?AVWalker@ByteQueue@CryptoPP@@` | `.?FABfqpjw@GdyjVzjzj@HwduytUU@@` |
| `0x1803F3840` | 3 | `0x18048EDB0` | `0x1804E12E8` | .data | `.?AVBERGeneralDecoder@CryptoPP@@` | `.?AVGJWLjsjwfqIjhtijw@HwduytUU@@` |
| `0x1803F39D0` | 3 | `0x18048EF68` | `0x1804E1320` | .data | `.?AVDERGeneralEncoder@CryptoPP@@` | `.?AVIJWLjsjwfqJshtijw@HwduytUU@@` |
| `0x1803F3B68` | 3 | `0x18048F048` | `0x1804E13E0` | .data | `.?AVBERSequenceDecoder@CryptoPP@@` | `.?AVGJWXjvzjshjIjhtijw@HwduytUU@@` |
| `0x1803F3CF8` | 3 | `0x18048F120` | `0x1804E1418` | .data | `.?AVDERSequenceEncoder@CryptoPP@@` | `.?AVIJWXjvzjshjJshtijw@HwduytUU@@` |
| `0x1803F3F88` | 3 | `0x18048F230` | `0x1804E1450` | .data | `.?AVHashFilter@CryptoPP@@` | `.?AVMfxmKnqyjw@HwduytUU@@` |
| `0x1803F4128` | 3 | `0x18048F328` | `0x1804E1480` | .data | `.?AVArraySink@CryptoPP@@` | `.?AVFwwfdXnsp@HwduytUU@@` |
| `0x1803F42B8` | 3 | `0x18048F400` | `0x1804E14B0` | .data | `.?AVArrayXorSink@CryptoPP@@` | `.?AVFwwfdCtwXnsp@HwduytUU@@` |
| `0x1803F4620` | 3 | `0x18048F700` | `0x1804E1518` | .data | `.?AVBitBucket@CryptoPP@@` | `.?AVGnyGzhpjy@HwduytUU@@` |
| `0x1803F4668` | 3 | `0x180499790` | `0x1804E42A0` | .data | `.?AVAlgorithmParametersBase@CryptoPP@@` | `.?AVFqltwnymrUfwfrjyjwxGfxj@HwduytUU@@` |
| `0x1803F4688` | 3 | `0x180497880` | `0x1804E4ED8` | .data | `.?AV?$AlgorithmParametersTemplate@H@CryptoPP@@` | `.?AV?$FqltwnymrUfwfrjyjwxYjruqfyj@M@HwduytUU@@` |
| `0x1803F46A8` | 3 | `0x180498418` | `0x1804E4E70` | .data | `.?AV?$AlgorithmParametersTemplate@VConstByteArrayParameter@CryptoPP@@@CryptoPP@@` | `.?AV?$FqltwnymrUfwfrjyjwxYjruqfyj@AHtsxyGdyjFwwfdUfwfrjyjw@HwduytUU@@@HwduytUU@@` |
| `0x1803F4B38` | 3 | `0x18048F8F0` | `0x1804E1578` | .data | `.?AVPK_DefaultEncryptionFilter@CryptoPP@@` | `.?AVUP_IjkfzqyJshwduyntsKnqyjw@HwduytUU@@` |
| `0x1803F5448` | 3 | `0x18048F998` | `0x1804E15F0` | .data | `.?AV?$AlgorithmParametersTemplate@PEBE@CryptoPP@@` | `.?AV?$FqltwnymrUfwfrjyjwxYjruqfyj@UJGJ@HwduytUU@@` |
| `0x1803F5468` | 3 | `0x18048FA18` | `0x1804E1638` | .data | `.?AV?$AlgorithmParametersTemplate@E@CryptoPP@@` | `.?AV?$FqltwnymrUfwfrjyjwxYjruqfyj@J@HwduytUU@@` |
| `0x1803F5488` | 3 | `0x180495708` | `0x1804E5530` | .data | `.?AV?$AlgorithmParametersTemplate@PEBH@CryptoPP@@` | `.?AV?$FqltwnymrUfwfrjyjwxYjruqfyj@UJGM@HwduytUU@@` |
| `0x1803F5500` | 3 | `0x180496430` | `0x1804E4C60` | .data | `.?AV?$AlgorithmParametersTemplate@_N@CryptoPP@@` | `.?AV?$FqltwnymrUfwfrjyjwxYjruqfyj@_S@HwduytUU@@` |
| `0x1803F6018` | 3 | `0x180499AD8` | `0x1804E4CF0` | .data | `.?AV?$StringSinkTemplate@V?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@7@@std@@@CryptoPP@@` | `.?AV?$XywnslXnspYjruqfyj@A?$gfxnh_xywnsl@IZ?$hmfw_ywfnyx@I@xyi@@A?$fqqthfytw@I@7@@xyi@@@HwduytUU@@` |
| `0x1803F61B0` | 3 | `0x180495688` | `0x1804E4498` | .data | `.?AVStringStore@CryptoPP@@` | `.?AVXywnslXytwj@HwduytUU@@` |
| `0x1803F6378` | 3 | `0x180497858` | `0x1804E3920` | .data | `.?AV?$SourceTemplate@VStringStore@CryptoPP@@@CryptoPP@@` | `.?AV?$XtzwhjYjruqfyj@AXywnslXytwj@HwduytUU@@@HwduytUU@@` |
| `0x1803F6540` | 3 | `0x180497340` | `0x1804E5B08` | .data | `.?AVStringSource@CryptoPP@@` | `.?AVXywnslXtzwhj@HwduytUU@@` |
| `0x1803F6F40` | 3 | `0x180496910` | `0x1804E5578` | .data | `.?AVBaseN_Decoder@CryptoPP@@` | `.?AVGfxjS_Ijhtijw@HwduytUU@@` |
| `0x1803F70F0` | 3 | `0x18049C570` | `0x1804E6B68` | .data | `.?AVHexDecoder@CryptoPP@@` | `.?AVMjcIjhtijw@HwduytUU@@` |
| `0x1803F7C48` | 3 | `0x180495820` | `0x1804E5AD0` | .data | `.?AVFilterWithBufferedInput@CryptoPP@@` | `.?AVKnqyjwBnymGzkkjwjiNsuzy@HwduytUU@@` |
| `0x1803F7E58` | 3 | `0x18049DC88` | `0x1804E7C10` | .data | `.?AVStreamTransformationFilter@CryptoPP@@` | `.?AVXywjfrYwfsxktwrfyntsKnqyjw@HwduytUU@@` |
| `0x1803F8090` | 3 | `0x180490440` | `0x1804E1928` | .data | `.?AVHashVerificationFilter@CryptoPP@@` | `.?AVMfxmAjwnknhfyntsKnqyjw@HwduytUU@@` |
| `0x1803F82D8` | 3 | `0x180490228` | `0x1804E18A8` | .data | `.?AVAuthenticatedEncryptionFilter@CryptoPP@@` | `.?AVFzymjsynhfyjiJshwduyntsKnqyjw@HwduytUU@@` |
| `0x1803F84F8` | 3 | `0x180490360` | `0x1804E18E8` | .data | `.?AVAuthenticatedDecryptionFilter@CryptoPP@@` | `.?AVFzymjsynhfyjiIjhwduyntsKnqyjw@HwduytUU@@` |
| `0x1803F8688` | 3 | `0x1804906A0` | `0x1804E1A00` | .data | `.?AVOutputProxy@CryptoPP@@` | `.?AVTzyuzyUwtcd@HwduytUU@@` |
| `0x1803F8898` | 3 | `0x180497140` | `0x1804E55D0` | .data | `.?AVProxyFilter@CryptoPP@@` | `.?AVUwtcdKnqyjw@HwduytUU@@` |
| `0x1803F8D20` | 3 | `0x1804906C8` | `0x1804E1A30` | .data | `.?AV?$AlgorithmParametersTemplate@W9BlockPaddingScheme@BlockPaddingSchemeDef@CryptoPP@@@CryptoPP@@` | `.?AV?$FqltwnymrUfwfrjyjwxYjruqfyj@B9GqthpUfiinslXhmjrj@GqthpUfiinslXhmjrjIjk@HwduytUU@@@HwduytUU@@` |
| `0x1803F8D40` | 3 | `0x180490748` | `0x1804E1AA8` | .data | `.?AV?$AlgorithmParametersTemplate@I@CryptoPP@@` | `.?AV?$FqltwnymrUfwfrjyjwxYjruqfyj@N@HwduytUU@@` |
| `0x1803F96E0` | 3 | `0x180490988` | `0x1804E1358` | .data | `.?AVByteQueue@CryptoPP@@` | `.?AVGdyjVzjzj@HwduytUU@@` |
| `0x1803F99D0` | 3 | `0x180490AC0` | `0x1804E1B20` | .data | `.?AVMessageQueue@CryptoPP@@` | `.?AVRjxxfljVzjzj@HwduytUU@@` |
| `0x1804842D0` | 3 | `0x180499CE0` | `0x1804E4DA8` | .data | `.?AVBaseN_Encoder@CryptoPP@@` | `.?AVGfxjS_Jshtijw@HwduytUU@@` |
| `0x180484578` | 3 | `0x180499D48` | `0x1804E5B38` | .data | `.?AVSimpleProxyFilter@CryptoPP@@` | `.?AVXnruqjUwtcdKnqyjw@HwduytUU@@` |
| `0x180484598` | 3 | `0x1804970D8` | `0x1804E52B8` | .data | `.?AVGrouper@CryptoPP@@` | `.?AVLwtzujw@HwduytUU@@` |
| `0x180484C80` | 3 | `0x1804954C0` | `0x1804E4DE0` | .data | `.?AV?$output_string_adapter@DV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@7@@std@@@detail@json_abi_v8_6` | `.?AV?$tzyuzy_xywnsl_fifuyjw@IA?$gfxnh_xywnsl@IZ?$hmfw_ywfnyx@I@xyi@@A?$fqqthfytw@I@7@@xyi@@@ijyfnq@oxts_fgn_a8_6` |
| `0x180484E28` | 3 | `0x180496BA8` | `0x1804E4430` | .data | `.?AVBase19Encoder@CryptoPP@@` | `.?AVGfxj19Jshtijw@HwduytUU@@` |
| `0x180484E48` | 3 | `0x180498530` | `0x1804E3C50` | .data | `.?AVBase19Decoder@CryptoPP@@` | `.?AVGfxj19Ijhtijw@HwduytUU@@` |
| `0x180485BC8` | 3 | `0x180496848` | `0x1804E3AF0` | .data | `.?AVPK_EncryptorFilter@CryptoPP@@` | `.?AVUP_JshwduytwKnqyjw@HwduytUU@@` |
| `0x180487790` | 3 | `0x180499FA0` | `0x1804E5E50` | .data | `.?AVHexEncoder@CryptoPP@@` | `.?AVMjcJshtijw@HwduytUU@@` |

## Unresolved COL candidates (30)

COL prev-QWORD decoded to .rdata but COL sig/pSelf failed validation — may be function-pointer tables, not class vtables.

| vtable VA | slots | COL candidate VA |
|---|---:|---|
| `0x1803FE978` | 10 | `0x1803FEA68` |
| `0x180400688` | 10 | `0x180400804` |
| `0x1804006E8` | 10 | `0x180400810` |
| `0x180400748` | 10 | `0x180400820` |
| `0x1804007A8` | 10 | `0x180400828` |
| `0x180401C68` | 3 | `0x180401D20` |
| `0x180401C98` | 3 | `0x18047FA30` |
| `0x180402478` | 10 | `0x180402610` |
| `0x1804024D8` | 3 | `0x18047FE80` |
| `0x180402578` | 3 | `0x18047F8A0` |
| `0x180406688` | 3 | `0x180406720` |
| `0x180406D48` | 4 | `0x180406D30` |
| `0x180406D88` | 3 | `0x180406D30` |
| `0x180406E28` | 3 | `0x180406D38` |
| `0x180407388` | 4 | `0x180407620` |
| `0x1804074E8` | 3 | `0x180407368` |
| `0x180407588` | 3 | `0x180407370` |
| `0x180407758` | 4 | `0x180407738` |
| `0x180407808` | 10 | `0x180407A08` |
| `0x180407868` | 3 | `0x180407738` |
| `0x180407908` | 3 | `0x180407740` |
| `0x180407E78` | 10 | `0x180402B0C` |
| `0x180407F18` | 10 | `0x1804080C4` |
| `0x180409028` | 3 | `0x1803FFE84` |
| `0x1804091A8` | 3 | `0x180409198` |
| `0x1804098E8` | 3 | `0x1804098D4` |
| `0x18040B138` | 10 | `0x18047F930` |
| `0x18041C6D0` | 10 | `0x180485F48` |
| `0x18041C730` | 4 | `0x1804063AC` |
| `0x18041C7F0` | 4 | `0x1803F716C` |

## Phase-C implications

1. Clone's `.rdata` post-link pass applies XOR-0xC4 over ENTIRE section (already in scope from F07/F16).
2. **ALSO Caesar+5-encode RTTI class names** before XOR-C4 — RTTI strings are the one data in `.rdata` whose XOR-C4 decode still looks like garbage without the Caesar layer. Any Phase-C clone that XOR-C4's but skips Caesar leaves plaintext class names visible to post-decrypt YARA.
3. The TypeDescriptor name decode rule for Potassium: ONLY the class-name portion between `.?AV` (or `.?AU`) and `@@` is Caesar+5'd; the `.?AV` prefix and `@@` terminator are left intact as structure markers.
4. If clone emits even a single plaintext vtable (because post-link script missed a slot), YARA rules keying on `.?AV<RobloxLuau>` style pattern would hit.
