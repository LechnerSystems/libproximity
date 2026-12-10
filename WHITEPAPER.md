# libproximity: Technical Whitepaper

libproximity is a planned open-source library in Rust that protects location and proximity features against tracking (draft 0.1). It combines a fixed grid with coarse distance bands, limits against spoofed positions, and a private proximity test in which the server sees no coordinates. The key exchange for that test combines ML-KEM-1024 (FIPS 203) with ECDH on the curve P-384, following NIST SP 800-227. The keys are signed with ML-DSA-87 (FIPS 204) and ECDSA P-384 (FIPS 186-5). An attack test suite checks any location API against known attacks.

## Problem

Every app that shows a distance to other people is a measuring device for their position. Someone who spoofs their own GPS position and queries the distance from three points can locate a person by trilateration. Researchers at KU Leuven obtained a nearly exact location this way for 6 of the 15 dating apps they studied (USENIX Security 2024).

The attacks need no vulnerability in the classic sense, only the normal API:

- **Exact trilateration:** The service shows the exact distance. Three queries from spoofed locations are enough.
- **Trilateration with rounded distances:** The service shows only rounded values. The attacker moves their own location step by step until the value flips, and knows the exact distance at that point.
- **Oracle trilateration:** The service shows only whether someone is nearby, for example through a distance filter. The attacker searches in three directions for the point where this signal flips.
- **Sorting:** A list sorted by distance reveals the distance even when no number is shown. The study shows this for Grindr.

The attacks only require that a service reveals distances or a proximity signal. The study names Tinder and LOVOO as services that prevent trilateration through grid snapping. So far, every application builds this protection itself. No reusable, audited library for it is known.

## Goals and threat model

Goal: Nobody can locate a device more precisely than the cell the app deliberately reveals. The cell size is an app setting and can be set larger per region or device.

| Attacker | Capabilities | Protection by libproximity |
| --- | --- | --- |
| Foreign client | Any spoofed positions, many queries, scripts | Grid, distance bands, limits (layers 1 and 2) |
| Several fake accounts (Sybil) | Spreads queries across accounts | Limits per device and target, only partly (see Limitations) |
| Authorized peer | Knows the shared key, can spoof their own position | The equality test reveals only whether both are in the same cell. Each message is valid for one run (layer 3) |
| Server operator, honest but curious | Sees all messages to the server | Learns nothing in the equality test, not even the result, as long as it colludes with neither side |
| Server and peer together | Share their knowledge | Not covered |
| Active attacker in the network, also with a quantum computer | Swaps public keys or impersonates the peer | Static keys are signed with ECDSA P-384 and ML-DSA-87. Both sides prove possession of their key |
| Record now, decrypt later | Stores the key exchange and attacks it with a future quantum computer | Key exchange with ML-KEM-1024, combined with ECDH on P-384 |

Out of scope: a compromised device, locating through IP address, cell towers or photos, and metadata such as online times. Apps must protect these channels separately.

## Architecture

The core is a Rust crate with no network or database access. It only computes: the app calls it on the server or the device and stores data itself. This keeps the library small, easy to audit, and independent of the backend.

| Module | Runs on | Task |
| --- | --- | --- |
| `grid` | Server, client | Map a position to a fixed cell, return the cell centre |
| `bands` | Server | Convert the distance between two cell centres into a coarse band |
| `limits` | Server | Detect implausible movements and query series, return a decision |
| `pairing` | Client, server | Signatures, authenticated hybrid key exchange, and private equality test after Narayanan et al. |
| `harness` | Development, CI | Run attack scenarios against any location API |

The bindings for .NET, Kotlin, Swift, Node.js and WebAssembly wrap the same crate. The public interface uses only numbers, strings and byte arrays, so every wrapper stays thin.

## Layer 1: Fixed grid and distance bands

Both positions are set to the centre of their cell before any distance is computed. The grid is fixed and the same for everyone. Repeated queries therefore always return the same result.

### Grid

Layer 1 uses the 1 km squares of the Military Grid Reference System (MGRS). The standard for it is NGA.STND.0037, version 2.0.0, by the National Geospatial-Intelligence Agency. The grid is based on UTM coordinates in 60 zones, each 6 degrees of longitude wide, between 80 degrees south and 84 degrees north, with exceptions at southern Norway and Svalbard. The reference system is WGS 84. A square is named by the coordinate of its south-west corner, shortened to the required number of digits, for example `18SUU8301` for a 1000-metre square. The standard shortens by truncation, not by rounding. For the USA, FGDC-STD-011-2001 defines the same grid as the U.S. National Grid.

The conversion from latitude and longitude to UTM coordinates follows IOGP 373-7-2, section 3.2.3.1, with the JHS formulas recommended there. The UTM parameters are in Table 4 of that document: scale factor 0.9996 and false easting 500,000 m at the central meridian, false northing 0 m at the equator in the northern hemisphere and 10,000,000 m in the southern hemisphere. For WGS 84 the document gives a = 6,378,137 m and 1/f = 298.2572236.

The KU Leuven study supports the protection for such square grids: LOVOO uses cells of 1 × 1 km, Tinder cells of 1 × 1 mile. Both compute distances only from the cell coordinates, and according to the study exact trilateration is then no longer possible. Rounding the distance instead of the positions is not enough, because rounded distances can be trilaterated too.

### Distance

The distance is the great-circle distance between the centres of the two cells. For this, the centres are converted back to latitude φ and longitude λ with the JHS formulas from IOGP 373-7-2.

```latex
d = 2R \arcsin\sqrt{\sin^2\frac{\varphi_B-\varphi_A}{2} + \cos\varphi_A\cos\varphi_B\,\sin^2\frac{\lambda_B-\lambda_A}{2}}, \qquad s = \min\{\, b_i \in B : d \le b_i \,\}
```

R is 6,378,137 m, the semi-major axis of WGS 84. The value holds for the sphere, not for the ellipsoid, and the band limits refer to this value. The formula is the same in both directions and does not depend on UTM zones or the hemisphere. Only the band s is shown, never d.

### Bands and order

The application sets the band limits B. The library ships no default values. The lowest limit must not be smaller than the cell size.

The library returns only the band. Within a band, the application must not sort by distance. The study shows for Grindr that sorting alone reveals the distance.

### What remains visible

An attacker can determine the cell of a device. The app reveals this precision deliberately. Where 1 km² is too precise, the app uses the 10 km squares of the same grid or hides distances. The library does not choose the cell size itself, because it has no population data. The application decides per region whether 1 km or 10 km applies.

### Cells at zone boundaries

According to the standard, the grid lines of each zone end at the zone boundary. The squares at the edge are clipped there. libproximity therefore merges them:

1. A square counts as complete if it lies entirely within its own zone and within the UTM range.
2. If a meridian cuts the square, the point counts toward the nearest complete square in the same row, in the direction of the central meridian.
3. If a parallel cuts the square, the point counts toward the nearest complete square in the same column, away from that parallel. This concerns the limits of the UTM range at 80 degrees south and 84 degrees north and the zone exceptions at 56, 64 and 72 degrees north.
4. If both apply, rule 2 comes first and rule 3 after it.

The cell identifier is computed from the south-west corner of the target square, not from the point. Every cell therefore has at least 1 km² in the grid. On the ground it is at least 0.997 km², because the UTM scale differs slightly from the distance on the ground. This rule is the project's own definition. The standard does not prescribe it. The library rejects positions outside the UTM range.

## Layer 2: Limits against spoofed positions and query series

Grid and bands limit what a single query reveals. The limits restrict how many queries an attacker can combine. The `limits` module stores nothing itself: the app passes in the previous state and gets back a decision (`allow`, `degrade`, `deny`) and the new state.

| Rule | Detects | Default reaction |
| --- | --- | --- |
| Speed between two positions above a threshold | Jumps caused by GPS spoofing | The new position is ignored for a lockout period |
| Too many different own cells per hour | Probing of cell boundaries | Bands become coarser for this account |
| Too many queries on the same target from different cells | Targeted trilateration | The target appears without a distance for this account |
| Many accounts on one device or network query the same target | Sybil attacks | Signal to the app, no automatic block |

The reaction is deliberately quiet, so an attacker cannot tell when throttling starts. The library ships the rules without default values. The application must set every threshold, otherwise the library rejects the configuration. No standard exists for these rules. The speed rule follows the peer-reviewed approach MaxPace by Hallgren, Ochoa and Sabelfeld (IEEE CNS 2016), which limits proximity queries by the speed of the requester. The test suite shows whether the chosen values stop the attacks from the study.

## Layer 3: Private proximity test between two parties

Two parties who share their location with each other learn only whether they are close to each other. No standard is known for this task. Layer 3 therefore adopts a published, peer-reviewed protocol: the asynchronous private equality test with a server (protocol 2) by Narayanan, Thiagarajan, Lakhani, Hamburg and Boneh (NDSS 2011).

The paper reduces the proximity test to an equality test. Three hexagonal grids, offset against each other, cover the plane, and a separate test runs for each grid. Two parties count as close if they are in the same cell in at least one of the three grids. With only two grids there would be points where two directly adjacent parties are not detected.

Because the earth is not a plane, the paper divides it into strips of 1 degree of latitude each and lays out the grids flat within each strip. At the strip boundaries the cells do not line up. According to the paper, there is a small error probability there. The grid size is configurable. The paper names 10 m, 100 m and 1000 m as presets.

The paper does not define how a cell becomes a number, and shows the offset of the grids only as a figure. libproximity defines both itself:

1. **Strip:** t is the latitude in degrees, rounded down, plus 90. Layer 3 applies in the same range as layer 1, from 80 degrees south to below 84 degrees north. t is therefore between 10 and 173.
2. **Plane:** Within the strip, `x = R · cos(φ_m) · λ` and `y = R · (φ - φ_s)`, with angles in radians. φ\_s is the southern edge and φ\_m the middle of the strip, and λ lies between -π and π. R is 6,378,137 m, the semi-major axis of WGS 84.
3. **Grid:** The hexagons have a side length a of at least 1000 m and are pointy-topped. The centres are at `(√3 · a · (q + r/2), 1.5 · a · r)` for integers q and r. The second grid is shifted by `(0, a)`, the third by `(0, -a)`. The centres of each grid therefore lie on vertices of the other two.
4. **Cell:** A point belongs to the cell with the nearest centre. On a tie, the smaller r wins, then the smaller q.
5. **Number:** `n = t · 2^24 + (r + 2) · 2^16 + (q + 32768)`. For a from 1000 m upward, `r + 2 < 256` and `q + 32768 < 65536` hold. So n is smaller than 180 · 2^24 and fits in 32 bits.

With this offset, the following holds in the plane of a strip: two points that are closer than `√3/2 · a` share a cell in at least one of the three grids. This is the same value the paper gives. It does not hold across strip boundaries or across the 180th meridian. On the ground, the east-west scale deviates at the edge of a strip, by up to 8 percent at 84 degrees north.

```mermaid
sequenceDiagram
    participant A as Party A (asks), knows kAB
    participant S as Server, knows kB, not kAB
    participant B as Party B, knows kAB and kB
    Note over A,B: k1, k2 = F(kAB, counter, grid) · r = F(kB, counter, grid) · all values modulo p
    B->>S: 1. mB = r·(b + k1) + k2, counter, grid
    S->>A: 2. current counter of B
    A->>S: 3. mA = a + k1
    S->>A: 4. m = r·mA - mB
    Note over A: 5. m + k2 = 0? Then same cell
    Note over B: B receives no message
```

*Private equality test after Narayanan et al., 5 steps. The server only computes with masked values.*

In the end, A learns only whether both are in the same cell. B receives no message, and the server sees only values that are masked with k1 and k2.

Prerequisites:

- **Keys:** A and B share the pair key `k_AB` (section Post-quantum security). Each client also shares a key with the server. For B this is `k_B`. It is created by the same authenticated exchange that two parties run with each other. Only B and the server know `k_B`.
- **Number space:** Locations are 32-bit numbers, and p is the prime 2^32 + 15, that is 4,294,967,311. Both come from the paper. Each side rejects received values that are not smaller than p.
- **PRF:** F is HMAC-SHA-256 per FIPS 198-1 over the string `libproximity/v1/pet`, the counter as a 64-bit number, and the number of the grid as one byte. NIST SP 800-108 lists HMAC as a PRF. The paper itself uses AES as the PRF.
- **Counter:** There is one counter per pair. Each run consumes its own counter value. The three grids therefore need three runs with three counter values.
- **Numbers from F:** The 32 bytes of F are split into two 128-bit numbers X1 and X2. `k1 = X1 mod p` and `k2 = X2 mod p`. For r, `r = (X1 mod (p - 1)) + 1`. This is how FIPS 186-5, Appendix A.4.1 prescribes it for values from 1 to n - 1. The 128 bits exceed the length of p by more than 64 bits, as the appendix requires. So r is never 0.

Flow, numbered as in the figure:

1. B increments the counter, computes `(k1, k2)` from `F(k_AB, counter, grid)` and r from `F(k_B, counter, grid)`, and sends `m_B = r·(b + k1) + k2` with the counter and the grid number to the server.
2. A fetches the current counter from the server and aborts if A has already used it.
3. A computes k1 and k2 and sends `m_A = a + k1`.
4. The server computes r and answers with `m = r·m_A - m_B`.
5. A checks whether `m + k2 = 0` holds. If so, both are in the same cell, otherwise not.

The paper shows the following properties for this protocol:

- It is secure as long as no two of the three parties collude. If the server colludes with one side, both learn the location of the other side.
- The server learns nothing, not even the result. Its view can be simulated with two random values.
- B learns nothing. Only A receives the result. For both directions the protocol runs twice.
- Each message from B is valid for exactly one run.
- Someone who lies about their own location can try guesses one at a time. For this, the paper refers to the limited query rate.
- If a party crosses a cell boundary, a nearby peer can observe that and infer closeness to the boundary. According to the paper, this cannot be eliminated.

The protocol needs no public-key cryptography. It needs only the PRF and arithmetic modulo p. According to the paper, the connection between client and server must use authenticated encryption. For this, libproximity requires TLS 1.3 per RFC 9846 with the hybrid group SecP384r1MLKEM1024 per RFC 10024. The three hexagonal grids are independent of the MGRS grid of layer 1.

## Post-quantum security

The pair key `k_AB` must also hold against future quantum computers. Otherwise someone could record the key exchange today and break it later ("harvest now, decrypt later"). NIST IR 8547 describes this threat for key exchange. The table names the scheme for each building block and the standard it is based on.

| Building block | Scheme | Basis | Assessment |
| --- | --- | --- | --- |
| Post-quantum KEM | ML-KEM-1024 | FIPS 203 | Security category 5, the highest of the three levels. NIST recommends ML-KEM-768 as the default and the other levels for higher protection needs (IR 8547). The BSI recommends ML-KEM-768 and ML-KEM-1024 (TR-02102-1). |
| Classical component | ECDH on the curve P-384 | NIST SP 800-56A Rev. 3, SP 800-186 | Not quantum-safe. 192 bits of classical security according to SP 800-186. Approved by NIST for key exchange. RFC 10024 combines P-384 with ML-KEM-1024 for TLS 1.3. In the BSI profile, brainpoolP384r1 takes its place. |
| Combiner | One-step key derivation with SHA3-256 | NIST SP 800-227 equation 15, SP 800-56C Rev. 2, FIPS 202 | According to NIST, preserves IND-CCA security if at least one component is IND-CCA secure and the hash function is modelled as a random oracle. |
| Authenticated exchange | Static and ephemeral KEM keys | NIST SP 800-227, section 5.2.5 | Both sides are authenticated. NIST states weak forward secrecy for the scheme. |
| Signature of the static keys | ML-DSA-87 and ECDSA P-384 with SHA-384 together | FIPS 204, FIPS 186-5, FIPS 180-4, BSI TR-02102-1 section 5.3.4 | ML-DSA-87 has security category 5. The BSI recommends post-quantum signatures only together with a classical signature and names ECDSA as a classical scheme. |
| Key confirmation | HMAC-SHA-256 with a dedicated confirmation key | NIST SP 800-227 section 4.4 and Appendix C.1, FIPS 198-1 | Approved for security strengths from 128 to 256 bits according to SP 800-227 |
| PRF in the equality test | HMAC-SHA-256 | NIST SP 800-108, FIPS 198-1, FIPS 180-4 | Symmetric |
| Random numbers | HMAC\_DRBG with SHA-256, seed from the operating system | NIST SP 800-90A Rev. 1, SP 800-57 Part 1 | 256 bits of security strength. The source of the seed depends on the platform. |
| Transport to the server | TLS 1.3 with SecP384r1MLKEM1024 | RFC 9846, RFC 10024 | Hybrid |
| Release signature | ML-DSA-87 and ECDSA P-384 in a separate signature file | FIPS 204, FIPS 186-5 | The BSI recommends post-quantum signatures for update paths in products with a lifetime beyond 2030. |

For the symmetric building blocks, NIST IR 8547 states: all NIST-approved symmetric schemes with at least 128 bits of classical security meet at least security category 1 by current assessment. The BSI advises 256-bit keys for symmetric encryption where long-term protection is needed. libproximity uses 256-bit keys for HMAC throughout. NIST no longer permits any quantum-vulnerable scheme, including ECDH and ECDSA, after 2035 (IR 8547).

### Profiles

libproximity has two profiles. They differ only in the classical curve and in the key derivation. ML-KEM-1024 and ML-DSA-87 are the same in both.

|  | Standard profile | BSI profile |
| --- | --- | --- |
| Curve for ECDH and ECDSA | P-384 (NIST SP 800-186) | brainpoolP384r1 (RFC 5639) |
| Basis for the curve choice | Approved by NIST for key exchange and ECDSA | Recommended by the BSI in TR-02102-1, Table B.3. NIST allows Brainpool for interoperability reasons (SP 800-186, Appendix H.1). |
| Key derivation | One-step with SHA3-256 (SP 800-56C, section 4) | Two-step with HMAC-SHA-256 (SP 800-56C, section 5). The BSI recommends two-step derivation and HKDF (TR-02102-1, Table B.1). |
| Label `domain_sep` | `libproximity/v1/P384-MLKEM1024/SHA3-256` | `libproximity/v1/BP384-MLKEM1024/HKDF-SHA256` |

Both curves work with 384-bit coordinates. For brainpoolP384r1, RFC 5639 gives a prime and a group order of 384 bits each, cofactor 1, and SHA-384 and SHA-512 as suitable hash functions. Keys, ciphertexts and signatures therefore have the same size in both profiles. Two parties must use the same profile. The profile is stated in every message except those of the equality test and enters the key derivation through `domain_sep`.

In the BSI profile, `K_E || K_M` is the input to the extraction step, with the default salt of zero bytes per SP 800-56C. Ciphertexts, public keys and `domain_sep` form the input to the expansion step. The following sections describe the standard profile.

For TLS, RFC 10024 names no hybrid group with Brainpool. In TR-02102-2 (version 2026-01), the BSI also recommends the group secp384r1 for TLS 1.3 and announces that it will recommend the hybrid group SecP384r1MLKEM1024 once the RFC is adopted. The connection to the server therefore uses SecP384r1MLKEM1024 in both profiles.

### Keys of a party

- **Identity key:** a signature key pair of ECDSA P-384 and ML-DSA-87. It serves only this hybrid signature. The BSI requires that key material for hybrid signatures is not used for anything else.
- **Static KEM key:** ECDH P-384 and ML-KEM-1024. The party signs it with its identity key. This signature takes the role of the certificate in SP 800-227.
- **Ephemeral KEM keys:** They are valid for one exchange and are deleted afterwards.

A signature is valid only if both component signatures are valid. The BSI recommends this combination because the hybrid signature then stays secure as long as one of the two schemes is secure. ML-DSA runs in the "hedged" variant and without pre-hashing. FIPS 204 specifies both as the default, and the BSI recommends it. ECDSA runs per FIPS 186-5 with SHA-384. The standard requires that hash function and curve reach the required security strength, and recommends the same strength for both.

For the validity period, the upper limits from NIST SP 800-57 Part 1, Table 1 apply. There, an identity key is a private signature key and is valid for 1 to 3 years. A static KEM key is a private static key-agreement key and is valid for 1 to 2 years. An ephemeral key is valid for exactly one exchange. libproximity treats the pair key like a symmetric master key with about 1 year. This mapping is the project's own classification. The application may set shorter periods.

### Composite KEM

Every KEM step uses a composite KEM per NIST SP 800-227, section 4.6.1. The classical half is ECDH as a KEM, as SP 800-227 describes it in section 5.1.1. The public key `ek_E` is a P-384 point. The ciphertext `c_E` is the ephemeral public point of the encapsulating side. The secret `K_E` is the x-coordinate of the shared point (SP 800-56A, section 5.7.1.2). The second half is ML-KEM-1024 with `ek_M`, `c_M` and `K_M`. The shared secret results from the one-step key derivation in SP 800-56C with SHA3-256:

```latex
K = \operatorname{SHA3-256}\big(\texttt{0x00000001} \,\|\, K_E \,\|\, K_M \,\|\, c_E \,\|\, c_M \,\|\, ek_E \,\|\, ek_M \,\|\, \text{domain\_sep}\big)
```

The leading 32-bit counter belongs to the derivation per SP 800-56C. All inputs have fixed lengths. `domain_sep` is the string `libproximity/v1/P384-MLKEM1024/SHA3-256`. ECDH comes first, as in RFC 10024 for SecP384r1MLKEM1024. According to SP 800-56C, SHA3-256 covers security strengths up to 256 bits in this derivation.

In SP 800-227, NIST states that the simple combiner KDF(K1, K2), which uses only the two secrets, does not preserve IND-CCA security, regardless of the KDF. FIPS 203 also warns that a combined KEM with ML-KEM as a component can lose IND-CCA2 security. That is why ciphertexts and public keys enter the computation. NIST relies on Giacon, Heuer and Poettering (PKC 2018) for this. The BSI recommends the same combiner in TR-02102-1.

### Authenticated key exchange

The exchange follows the example for mutually authenticated key exchange in NIST SP 800-227, section 5.2.5. Key confirmation per section 4.4 is added, which NIST names there as a possible addition. The same exchange runs between a client and the server to create the server key for layer 3.

1. A and B exchange their signed static keys. Each side verifies both signatures of the other and aborts on an error.
2. A generates an ephemeral KEM key `ek`. A encapsulates to B's static key and obtains `K_B` and `c_B`. A sends `ek` and `c_B`.
3. B encapsulates to `ek` and obtains `K` and `c`. B encapsulates to A's static key and obtains `K_A` and `c_A`. B decapsulates `c_B`. B sends `c` and `c_A`.
4. A decapsulates `c` and `c_A`.
5. Both derive 64 bytes from the three secrets, again with the one-step derivation from SP 800-56C and SHA3-256.
6. B sends `HMAC-SHA-256(KC_Key, MAC_Data)` with the label `KC_1_D`. A answers with the label `KC_2_E`.

```latex
\mathit{KC\_Key} \,\|\, k_{AB} = \operatorname{KDF}\big(Z = K \,\|\, K_A \,\|\, K_B,\;\; \mathit{FixedInfo} = \text{ake\_sep} \,\|\, \text{pair\_id},\;\; L = 512\big)
```

`ake_sep` is the string `libproximity/v1/AKE/P384-MLKEM1024/SHA3-256` in the standard profile and `libproximity/v1/AKE/BP384-MLKEM1024/HKDF-SHA256` in the BSI profile. It deliberately differs from `domain_sep`, so the two derivations never have the same input.

The first 32 bytes are the confirmation key `KC_Key`, the second 32 bytes the pair key `k_AB`. SP 800-227 specifies this order in section 4.4.2. `KC_Key` serves only the confirmation and is deleted afterwards, as the standard requires.

`MAC_Data` follows the format in section 4.4.1: the label, the identity keys of both sides, and the ephemeral values of both sides. The ephemeral value of A is the whole `InitMsg`, that of B the whole `RespMsg` without its HMAC field. B carries the label for the decapsulating side, because B decapsulates the first ciphertext. A carries the label for the encapsulating side. SP 800-227 names exactly these two labels for a bilateral confirmation.

A side proves possession of its static key by being able to decapsulate the ciphertext addressed to it. Only then is its key confirmation correct. The ephemeral key is deleted after the exchange (SP 800-227, requirement RS6).

### Obligations from the standards

- Before the library encapsulates to a foreign ML-KEM key, it checks the key per FIPS 203, section 7.2. Before each decapsulation it checks the ciphertext per section 7.3. If a check fails, the call aborts with an error.
- The library fully validates every received P-384 point per SP 800-56A, section 5.6.2.3.3. RFC 9846 and RFC 10024 require this check for TLS.
- Random values need a generator with at least 256 bits of security. FIPS 203 requires this for ML-KEM-1024 and FIPS 204 for ML-DSA-87. libproximity uses its own HMAC\_DRBG per SP 800-90A for this, see section Random numbers.
- Intermediate values are deleted as soon as they are no longer needed (FIPS 203, section 3.3).
- ML-KEM does not report a wrong ciphertext as an error. FIPS 203 forbids outputting the internal rejection signal in any form. Whether both sides have the same key only shows in the key confirmation.
- According to FIPS 204, the context of an ML-DSA signature may be at most 255 bytes long. libproximity sets it to `libproximity/v1/bundle`. For ECDSA, the same string stands at the start of the signed message.

### Random numbers

FIPS 203 and FIPS 204 require random values from an approved generator with at least 256 bits of security strength. For this, libproximity runs its own HMAC\_DRBG with SHA-256 per NIST SP 800-90A, section 10.1.2. SP 800-57 Part 1 assigns SHA-256 a security strength of 256 bits for random number generators.

- **Start:** 256 bits of entropy and a nonce with 128 bits of entropy, as SP 800-90A requires for this security strength. Both come from the operating system.
- **Refresh:** Before every key generation, the library fetches a fresh 256 bits from the operating system and performs a reseed.
- **State:** The internal state never leaves the library and is deleted on exit.

NIST SP 800-90C describes this setup as a tree of generators (RBGC): an application runs its own DRBG and obtains the seed from the operating system's generator on the same device. For this, the standard requires that all components are validated against the SP 800-90 series and FIPS 140, and that seed and internal state do not leave the device. The vendors document the following about their generators:

| Platform | Interface | Vendor statement |
| --- | --- | --- |
| Windows | `ProcessPrng` | For `BCryptGenRandom`, Microsoft names CTR\_DRBG per NIST SP 800-90. The Cryptographic Primitives Library of Windows 11 22H2 has the FIPS 140 certificate CMVP #5410, and its algorithm list names "Counter DRBG". |
| macOS, iOS | `CCRandomGenerateBytes` | Apple describes the kernel's generator as derived from Fortuna and designed for 256 bits. According to Apple, the corecrypto modules have been validated under FIPS 140-3 since 2020. The page that was read says nothing about the random number generator. |
| Linux, Android | System call `getrandom` | The manual pages name no standard. |
| Browser | `Crypto.getRandomValues` | The W3C specification requires cryptographically secure random bytes. It names no standard and no lower bound for the entropy. |

The generator itself is thus the same on every platform and standardized. A formal approval under SP 800-90C requires that the operating system's generator is validated too. A documented indication of that exists only for Windows. On the other platforms the setup is technically the same, but not formally approved.

### What the signature does not provide

The signature binds the static KEM key to an identity key, also against an attacker with a quantum computer. libproximity cannot know who an identity key belongs to. SP 800-227 requires a trusted party for this, or a proof of possession together with verification of the real identity. That remains the application's task.

### Existing channel as an alternative

If the application already has an end-to-end encrypted channel, a device can send `k_AB` over it as 32 random bytes. The key is then as well protected as that channel. For the Signal protocol with PQXDH, the specification (revision 3) says this means: protection against "harvest now, decrypt later", but no quantum-safe authentication and no protection against active attackers with a quantum computer.

### Release signature

The package registry documentation that was read names no post-quantum signatures. NuGet requires an RSA certificate with at least 2048 bits, npm signs through Sigstore, and Maven Central requires GPG/PGP. Every libproximity release therefore also gets a signature file. It contains an ECDSA P-384 and an ML-DSA-87 signature over the SHA-384 checksums of all package files. Both signatures must be valid. The public release key is in the source code repository.

### Implementations in Rust

The table shows the preselected Rust crates and what their documentation says about their status.

| Scheme | Crate | Status according to the documentation |
| --- | --- | --- |
| ML-KEM-1024 | `ml-kem` 0.3.7 or `libcrux-ml-kem` 0.0.13 | `ml-kem`: FIPS 203 final, never independently audited. `libcrux-ml-kem`: parts formally verified with hax and F\*, constant time described as "best effort". |
| ECDH and ECDSA on P-384 | `p384` 0.14.0 | Features `ecdh` and `ecdsa`. Never independently audited. One arithmetic core comes from the formally verified fiat-crypto. |
| brainpoolP384r1 | `bp384` 0.14.0 | Curve types for brainpoolP384r1. The page does not mention ECDH or ECDSA. |
| ML-DSA-87 | `ml-dsa` 0.1.3 | FIPS 204 final, never independently audited. The page does not mention the context or the "hedged" variant. |
| HMAC\_DRBG | `hmac-drbg` 0.3.0 | Does not mention SP 800-90A. A reseed is not described. |
| SHA-3 and HMAC | `sha3` 0.12.0, `hmac` 0.13.0 | No statement about audits |
| MGRS and UTM | `geoconvert` 1.0.2 | Translation of a part of GeographicLib to Rust |
| Erasing secrets | `zeroize` 1.9.2 | Erases memory in a way that the compiler does not remove the step |
| Seed of the random number generator | `getrandom` 0.4.4 | Calls the operating system's source and prefers to abort rather than return insecure values |

No crate is designated as a validated cryptographic module, as SP 800-227 presupposes for secure use. Where a crate does not document a requirement, such as the context for ML-DSA, the reseed for HMAC\_DRBG, or ECDH on Brainpool, the implementation must meet and test it itself. The external audit makes the final choice.

## Attack test suite

The `harness` test suite attacks a location API the way an attacker would and measures how precisely it can locate a test account. The result is one number per scenario: the error of the estimated position in metres. A value below the cell size counts as a failure.

| Scenario | Procedure |
| --- | --- |
| Exact trilateration | Three or more spoofed positions, intersection of the distance circles |
| Oracle search | Move the own position step by step until the band flips, join the boundaries into an area |
| Repetition | Send the same query many times. The answer must not change |
| Sorting | Move the own position and watch the order of the list |
| Slow probing | The same attacks, spread over hours and days to get under the limits |
| Sybil | The same attacks, spread over several accounts |

The estimate follows the definitions of the KU Leuven study. From three positions P and the distances D, the location results as the intersection of the three circles with radius D around P. For rounded values and for the proximity signal, the suite first searches for the points where the value flips and computes with the distance known there.

The app provides an adapter with two functions: set the own position, and query a distance or a list. The suite runs as a command-line tool and as a CI step.

The suite may only run against your own systems or with the operator's permission, and only with your own test accounts. Findings in third-party apps go to the operator first through responsible disclosure.

## Interfaces

The interfaces have three levels: the Rust API, a stable C ABI for all bindings, and a versioned message format for everything that goes over the network. Names and types are a draft and can change until 1.0.

### Rust API

```rust
// Profile: Standard (P-384) or BSI (brainpoolP384r1)
enum Profile { Standard, Bsi }

// grid (layer 1, MGRS)
Grid::mgrs(precision_m: u32) -> Result<Grid, Error>      // 1000 or 10000
Grid::snap(&self, p: LatLng) -> Result<Cell, Error>      // merges clipped squares
Cell::reference(&self) -> String        // e.g. "18SUU8301", the only thing the app stores
Cell::center(&self) -> GridPoint        // zone, easting, northing in metres

// bands: no default values
Bands::new(upper_limits_m: &[u32]) -> Result<Bands, Error>
Bands::between(&self, a: &Cell, b: &Cell) -> Band

// limits: stateless, no default values, the app stores LimitState
LimitPolicy::new(config: LimitConfig) -> Result<LimitPolicy, Error>
check_move(p: &LimitPolicy, s: &LimitState, to: &Cell, at_unix_s: i64) -> (Decision, LimitState)
check_query(p: &LimitPolicy, s: &LimitState, target: TargetId, from: &Cell, at_unix_s: i64) -> (Decision, LimitState)

// identity: ECDSA + ML-DSA-87, only for the hybrid signature
identity::generate(profile: Profile) -> Result<(IdentityKey, IdentitySecret), Error>
identity::sign_bundle(id: &IdentitySecret, bundle: &PublicBundle) -> Result<SignedBundle, Error>
identity::verify_bundle(id: &IdentityKey, signed: &SignedBundle) -> Result<PublicBundle, Error>

// pairing::kem: ECDH + ML-KEM-1024, derivation per SP 800-56C
kem::keypair(profile: Profile) -> Result<(PublicBundle, SecretBundle), Error>

// pairing::ake: authenticated exchange per SP 800-227, section 5.2.5
// applies between two parties and between client and server
ake::start(own: &SecretBundle, own_signed: &SignedBundle, peer_id: &IdentityKey,
           peer: &SignedBundle, pair_id: PairId) -> Result<(InitState, InitMsg), Error>      // A
ake::respond(own: &SecretBundle, own_signed: &SignedBundle, peer_id: &IdentityKey,
             peer: &SignedBundle, msg: &InitMsg, pair_id: PairId) -> Result<(RespState, RespMsg), Error>  // B
ake::finish(state: InitState, msg: &RespMsg) -> Result<(PairKey, ConfirmMsg), Error>        // A
ake::confirm(state: RespState, msg: &ConfirmMsg) -> Result<PairKey, Error>                  // B
PairKey::from_bytes(k: [u8; 32]) -> PairKey   // k_AB from an existing channel

// pairing::pet: equality test after Narayanan et al., protocol 2
pet::cell(grid: u8, side_m: u32, p: LatLng) -> Result<u32, Error>     // grid 0 to 2, side length from 1000 m
pet::responder_msg(k_ab: &PairKey, k_srv: &PairKey, ctr: u64, grid: u8, own: u32) -> ResponderMsg             // B
pet::initiator_msg(k_ab: &PairKey, ctr: u64, grid: u8, own: u32) -> InitiatorMsg                              // A
pet::server_eval(k_srv: &PairKey, a: &InitiatorMsg, b: &ResponderMsg) -> Result<ServerMsg, Error>   // server
pet::finish(k_ab: &PairKey, ctr: u64, grid: u8, m: &ServerMsg) -> bool                                        // A

// release: verify the signature file of a release
release::verify(checksums: &[u8], signature: &ReleaseSignature, key: &IdentityKey) -> Result<(), Error>
```

`start` and `respond` first verify both signatures of the other side and then the keys per FIPS 203 and SP 800-56A. Every step can fail. B receives the pair key only when A's confirmation is correct.

Secret types (`PairKey`, `SecretBundle`) erase their memory when they go out of scope and cannot be printed or serialized, except through an explicit export function.

### C ABI

All bindings call the same C functions. Every function returns a status code, data flows through byte buffers, and the library frees its own memory itself.

```c
typedef struct { uint8_t *ptr; size_t len; } lp_buffer;
typedef struct lp_ake_state lp_ake_state;   /* opaque, contains secret values */

#define LP_PROFILE_STANDARD 1   /* P-384 */
#define LP_PROFILE_BSI      2   /* brainpoolP384r1 */

int32_t lp_grid_snap(uint32_t precision_m, double lat, double lng, lp_buffer *cell_ref_out);
int32_t lp_bands_between(const uint32_t *limits_m, size_t n,
                         const char *cell_ref_a, const char *cell_ref_b, uint8_t *band_out);

int32_t lp_identity_generate(uint8_t profile, lp_buffer *public_out, lp_buffer *secret_out);
int32_t lp_identity_sign_bundle(const uint8_t *id_secret, size_t id_len,
                                const uint8_t *bundle, size_t bundle_len, lp_buffer *signed_out);
int32_t lp_identity_verify_bundle(const uint8_t *id_public, size_t id_len,
                                  const uint8_t *signed_bundle, size_t signed_len);

int32_t lp_kem_keypair(uint8_t profile, lp_buffer *public_out, lp_buffer *secret_out);

int32_t lp_ake_start(const uint8_t *own_secret, size_t own_secret_len, const uint8_t *own_signed, size_t own_signed_len,
                     const uint8_t *peer_id, size_t peer_id_len, const uint8_t *peer_signed, size_t peer_signed_len,
                     const uint8_t pair_id[16], lp_ake_state **state_out, lp_buffer *init_msg_out);
int32_t lp_ake_respond(const uint8_t *own_secret, size_t own_secret_len, const uint8_t *own_signed, size_t own_signed_len,
                       const uint8_t *peer_id, size_t peer_id_len, const uint8_t *peer_signed, size_t peer_signed_len,
                       const uint8_t *init_msg, size_t init_len, const uint8_t pair_id[16],
                       lp_ake_state **state_out, lp_buffer *resp_msg_out);
int32_t lp_ake_finish(lp_ake_state *state, const uint8_t *resp_msg, size_t resp_len,
                      uint8_t key_out[32], lp_buffer *confirm_msg_out);
int32_t lp_ake_confirm(lp_ake_state *state, const uint8_t *confirm_msg, size_t confirm_len, uint8_t key_out[32]);
void    lp_ake_state_free(lp_ake_state *state);

int32_t lp_pet_cell(uint8_t grid, uint32_t side_m, double lat, double lng, uint32_t *cell_out);
int32_t lp_pet_responder_msg(const uint8_t k_ab[32], const uint8_t k_srv[32], uint64_t ctr, uint8_t grid, uint32_t cell, lp_buffer *msg_out);
int32_t lp_pet_initiator_msg(const uint8_t k_ab[32], uint64_t ctr, uint8_t grid, uint32_t cell, lp_buffer *msg_out);
int32_t lp_pet_server_eval(const uint8_t k_srv[32], const uint8_t *a_msg, size_t a_len,
                           const uint8_t *b_msg, size_t b_len, lp_buffer *msg_out);
int32_t lp_pet_finish(const uint8_t k_ab[32], uint64_t ctr, uint8_t grid, const uint8_t *server_msg, size_t len, bool *equal_out);

int32_t lp_release_verify(const uint8_t *checksums, size_t checksums_len,
                          const uint8_t *signature, size_t signature_len,
                          const uint8_t *release_key, size_t key_len);

void    lp_buffer_free(lp_buffer buf);
```

The functions for `limits` follow the same pattern.

### Message format v1

All numbers are big-endian. Messages with keys or signatures start with version, profile (`0x01` standard, `0x02` BSI) and type. A curve point is encoded uncompressed and is 97 bytes long. This representation and the order ECDH before ML-KEM match RFC 10024. RFC 9846 and BSI TR-03111 describe the same point representation: one byte with the value 4, followed by X and Y with 48 bytes each. The other sizes come from FIPS 203, Table 3 (ML-KEM-1024) and FIPS 204, Table 2 (ML-DSA-87). A KEM key consists of the curve point (97 B) and the ML-KEM-1024 key (1568 B). A ciphertext consists of the ephemeral curve point (97 B) and the ML-KEM-1024 ciphertext (1568 B). An ECDSA signature consists of r and s with 48 bytes each. This is the plain format from BSI TR-03111, section 5.2.1, which the guideline recommends for all applications.

| Message | Layout | Size |
| --- | --- | --- |
| `IdentityKey` | Version `0x01` · profile · type `0x01` · curve point 97 B · ML-DSA-87 key 2592 B | 2692 B |
| `PublicBundle` | Version `0x01` · profile · type `0x03` · KEM key 1665 B | 1668 B |
| `SignedBundle` | Version `0x01` · profile · type `0x02` · `PublicBundle` 1668 B · ECDSA signature 96 B · ML-DSA-87 signature 4627 B | 6394 B |
| `InitMsg` | Version `0x01` · profile · type `0x04` · ephemeral KEM key 1665 B · ciphertext `c_B` 1665 B | 3333 B |
| `RespMsg` | Version `0x01` · profile · type `0x05` · ciphertext `c` 1665 B · ciphertext `c_A` 1665 B · HMAC-SHA-256 32 B | 3365 B |
| `ConfirmMsg` | Version `0x01` · profile · type `0x09` · HMAC-SHA-256 32 B | 35 B |
| `ResponderMsg` | Version `0x01` · type `0x06` · `pair_id` 16 B · counter u64 · grid 1 B · value `m_B` 5 B | 32 B |
| `InitiatorMsg` | Version `0x01` · type `0x07` · `pair_id` 16 B · counter u64 · grid 1 B · value `m_A` 5 B | 32 B |
| `ServerMsg` | Version `0x01` · type `0x08` · `pair_id` 16 B · counter u64 · grid 1 B · value `m` 5 B | 32 B |
| `ReleaseSignature` | Version `0x01` · profile · type `0x0A` · ECDSA signature 96 B · ML-DSA-87 signature 4627 B | 4726 B |

The messages of the equality test carry no profile byte. Their values are numbers modulo p and need 33 bits, that is 5 bytes. The receiver rejects values that are not smaller than p.

A new format version gets a new version byte and a new `domain_sep`.

### Error model

| Error | Code | Example |
| --- | --- | --- |
| `InvalidCoordinate` | 1 | Latitude outside ±90°, `NaN`, position outside the UTM range |
| `InvalidConfig` | 2 | Bands not ascending, a threshold of the limits is missing, side length below 1000 m |
| `Malformed` | 3 | Message too short, wrong type, value not smaller than p, messages from A and B with different grid numbers |
| `UnsupportedVersion` | 4 | Unknown version byte |
| `InvalidKey` | 5 | ML-KEM key fails the check per FIPS 203 section 7.2, curve point fails the check per SP 800-56A |
| `RandomFailure` | 6 | The operating system delivers no seed for the random number generator |
| `ConfirmationFailed` | 7 | The key confirmation does not match |
| `StaleCounter` | 8 | Counter already used, or the messages from A and B carry different counters |
| `SignatureInvalid` | 9 | One of the two signatures is invalid |
| `ProfileMismatch` | 10 | The two sides use different profiles |

In Rust this is an `enum Error`. The bindings map the code to the usual form of the language: `LibProximityException` in .NET, `throws` in Kotlin and Swift, `Error` with `code` in JavaScript.

### Example in C#

```csharp
using LibProximity;

var grid = Grid.Mgrs(1000);
var a = grid.Snap(48.2082, 16.3738);
var b = grid.Snap(48.1920, 16.3150);

var bands = new Bands(2000, 5000, 10000, 25000);   // limits in metres, chosen by the app
var band = bands.Between(a, b);
```

### Packages

| Platform | Package | Tooling |
| --- | --- | --- |
| Rust | Crate `libproximity` | Cargo |
| .NET and MAUI | NuGet `LibProximity` | `csbindgen`, native libraries under `runtimes/<rid>/native/`, iOS statically through `__Internal` |
| Android | Maven AAR | `uniffi`, `cargo-ndk` |
| iOS and macOS | Swift package with `.xcframework` | `uniffi` |
| Node.js | npm `libproximity` | `napi-rs` |
| Browser | npm `libproximity-wasm` | `wasm-pack` |

All packages are built in CI from the same commit and signed through the registries' mechanisms, npm packages with provenance. The release signature with ML-DSA-87 and ECDSA P-384 comes on top. License: Apache-2.0 or MIT, so commercial apps can include the library too.

## Limitations and open questions

- There is no implementation yet. This document describes the design.
- Before production use, the library needs an external audit. Funding is open. According to their own documentation, the preselected Rust crates are not independently audited, and none is a validated cryptographic module.
- The cell itself remains visible. The KU Leuven study considers even a grid of about 111 m insufficient in sparsely populated areas. The application chooses the cell size per region.
- The MGRS standard NGA.STND.0037 was read from a copy on a third-party site, because the NGA server was unreachable. The NGA formula document (NGA.SIG.0012) could not be retrieved. The conversion formulas therefore come from IOGP 373-7-2.
- The rule for clipped squares, the encoding of the hexagonal cells, and the offset of the three grids are the project's own definitions. An independent review run recomputed them and found errors, which have been fixed. That does not replace an external audit.
- No standard exists for the limits of layer 2. The speed rule relies on MaxPace. The other rules are the project's own definitions. The test suite must show their effect.
- No standard is known for the private proximity test. Layer 3 relies on a peer-reviewed paper from 2011. The protocol does not protect when the server colludes with one side.
- SP 800-227 lists the authenticated exchange as an example, not as an approved protocol of its own. The format of the confirmation data is described there for one KEM step. Applying it to three steps is the project's own adaptation.
- The signatures bind the KEM keys to an identity key. The application must establish who an identity key belongs to.
- In the BSI profile, the connection to the server runs over P-384. The BSI has announced the hybrid group with ML-KEM-1024, but has not yet recommended it in the version of TR-02102-2 that was read.
- NIST SP 800-224, the successor to FIPS 198-1, is still a draft. libproximity relies on FIPS 198-1.
- A formal approval of the random number generator under SP 800-90C requires a validated operating system generator. That is documented only for Windows.
- ML-KEM-1024 and ML-DSA-87 make the messages larger. A signed static key has 6394 bytes.
- The application sets the band limits and the limit thresholds. The library prescribes no values for them.

## Roadmap

A version is only done when the test suite repels all known attacks with an error above the cell size.

1. **0.1:** `grid`, `bands` and `harness` in Rust. Reference integration in a sample application.
2. **0.2:** `limits` and the .NET binding as a NuGet package. Publication of the source code and the test suite.
3. **0.3:** Layer 3 with authenticated hybrid key exchange, both profiles, HMAC\_DRBG and the equality test after Narayanan et al. Implementation behind a feature flag.
4. **Audit:** External review of specification and code. The report is published.
5. **1.0:** Stable API, bindings for Kotlin, Swift, Node.js and WebAssembly, signed packages in all registries.

## Sources

- [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf), NIST, 2024
- [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf), NIST, 2024
- [FIPS 186-5: Digital Signature Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf), NIST
- [FIPS 202: SHA-3 Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf), NIST, August 2015
- [FIPS 180-4: Secure Hash Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf), NIST, August 2015
- [FIPS 198-1: The Keyed-Hash Message Authentication Code (HMAC)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.198-1.pdf), NIST, July 2008
- [NIST SP 800-224: Keyed-Hash Message Authentication Code (HMAC)](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-224.ipd.pdf), draft, June 2024
- [NIST SP 800-227: Recommendations for Key-Encapsulation Mechanisms](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf), September 2025
- [NIST SP 800-56A Rev. 3: Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Ar3.pdf)
- [NIST SP 800-56C Rev. 2: Recommendation for Key-Derivation Methods in Key-Establishment Schemes](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Cr2.pdf)
- [NIST SP 800-57 Part 1 Rev. 5: Recommendation for Key Management](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf), May 2020
- [NIST SP 800-108r1: Recommendation for Key Derivation Using Pseudorandom Functions](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf)
- [NIST SP 800-186: Elliptic Curve Domain Parameters](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf), February 2023
- [NIST SP 800-90A Rev. 1: Random Number Generation Using Deterministic Random Bit Generators](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90Ar1.pdf), June 2015
- [NIST SP 800-90C: Recommendation for Random Bit Generator (RBG) Constructions](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90C.pdf), September 2025
- [NIST IR 8547: Transition to Post-Quantum Cryptography Standards](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf), October 2026
- [BSI TR-02102-1: Cryptographic Mechanisms, Recommendations and Key Lengths](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf?__blob=publicationFile), version 2026-01
- [BSI TR-02102-2: Use of Transport Layer Security (TLS)](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-2.pdf?__blob=publicationFile), version 2026-01
- [BSI TR-03111: Elliptic Curve Cryptography](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03111/BSI-TR-03111_V-2-1_pdf.pdf?__blob=publicationFile), version 2.10
- [RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/), Proposed Standard, August 2026
- [RFC 9846: The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc9846.txt), Standards Track, July 2026
- [RFC 5639: ECC Brainpool Standard Curves and Curve Generation](https://www.rfc-editor.org/rfc/rfc5639.txt), Informational, March 2010
- [NGA.STND.0037, version 2.0.0: Universal Grids and Grid Reference Systems](https://legallandconverter.com/files/NGA.STND.0037_2.0.0_GRIDS.pdf), National Geospatial-Intelligence Agency, 28 February 2014, copy on a third-party site
- [FGDC-STD-011-2001: United States National Grid](https://www.fgdc.gov/standards/projects/usng/fgdc_std_011_2001_usng.pdf), Federal Geographic Data Committee
- [IOGP Publication 373-7-2: Geomatics Guidance Note 7, part 2](https://www.iogp.org/wp-content/uploads/2019/09/373-07-02.pdf), September 2019
- [W3C Web Cryptography Level 2](https://www.w3.org/TR/WebCryptoAPI/), First Public Working Draft, 22 April 2025
- [KEM Combiners](https://eprint.iacr.org/2018/024), Giacon, Heuer and Poettering, PKC 2018
- [The PQXDH Key Agreement Protocol](https://signal.org/docs/specifications/pqxdh/), Signal, revision 3
- [Swipe Left for Identity Theft: An Analysis of User Data Privacy Risks on Location-based Dating Apps](https://people.cs.kuleuven.be/~stijn.volckaert/papers/2024_USENIX_Dating.pdf), Dhondt et al., USENIX Security 2024
- [Location Privacy via Private Proximity Testing](https://crypto.stanford.edu/~dabo/pubs/papers/locpriv.pdf), Narayanan et al., NDSS 2011
- [MaxPace: Speed-Constrained Location Queries](https://www.cse.chalmers.se/~andrei/cns16.pdf), Hallgren, Ochoa and Sabelfeld, IEEE CNS 2016
- Operating system random number generators: [Microsoft BCryptGenRandom](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgenrandom), [Microsoft FIPS 140 for Windows 11](https://learn.microsoft.com/en-us/windows/security/security-foundations/certification/validations/fips-140-windows11), [Apple Platform Security](https://support.apple.com/guide/security/random-number-generation-seca0c73a75b/web), [Apple certifications](https://support.apple.com/guide/certifications/apple-cryptographic-module-validation-apc30d0ed034/web), [Linux getrandom(2)](https://man7.org/linux/man-pages/man2/getrandom.2.html)
- Package registries: [NuGet Signed packages reference](https://learn.microsoft.com/en-us/nuget/reference/signed-packages-reference), [npm Generating provenance statements](https://docs.npmjs.com/generating-provenance-statements), [Maven Central Requirements](https://central.sonatype.org/publish/requirements/)
- Documentation of the Rust crates on docs.rs: [ml-kem](https://docs.rs/ml-kem/latest/ml_kem/), [libcrux-ml-kem](https://docs.rs/libcrux-ml-kem/latest/libcrux_ml_kem/), [p384](https://docs.rs/p384/latest/p384/), [bp384](https://docs.rs/bp384/latest/bp384/), [ml-dsa](https://docs.rs/ml-dsa/latest/ml_dsa/), [hmac-drbg](https://docs.rs/hmac-drbg/latest/hmac_drbg/), [geoconvert](https://docs.rs/geoconvert/latest/geoconvert/), [zeroize](https://docs.rs/zeroize/latest/zeroize/), [getrandom](https://docs.rs/getrandom/latest/getrandom/)

Not retrievable, or cited only through the documents named above: NGA.SIG.0012 (NGA formulas, server unreachable), NIST SP 800-90B, and Bos et al., CRYSTALS-Kyber (origin of the exchange example in SP 800-227). Of Giacon et al., only the abstract was read. Figure 1 in Narayanan et al. could not be displayed.
