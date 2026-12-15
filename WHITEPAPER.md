# libproximity: Technical Whitepaper

10 December 2026

libproximity is an open-source library in Rust that protects location and proximity features against tracking. It combines a fixed grid with coarse distance bands, limits against spoofed positions, and a private proximity test in which the server sees no coordinates. The grid, the bands and the limits compute on the server with positions in the clear. Only the proximity test hides the location from the server. The key exchange for that test combines ML-KEM-1024 (FIPS 203) with ECDH on the curve P-384, following NIST SP 800-227. The keys are signed with ML-DSA-87 (FIPS 204) and ECDSA P-384 (FIPS 186-5). An attack test suite checks any location API against known attacks.

## Guarantees at a glance

Each statement in this paper that holds only under a condition points back to this table. The sections named in the last column explain the details.

| Attacker | Protected | Protected only if | Not protected |
| --- | --- | --- | --- |
| Other users, through layers 1 and 2 | The position within the cell. Spoofed positions and query series gain little within the limits | The application uses `snap_sticky` with every position and sets the limits | The cell the application reveals, and every change of it. Over weeks this shows home and work (Limitations) |
| Several fake accounts | The same as above for each account | The application acts on the Sybil signal | Accounts that spread their queries get more answers. The signal blocks nothing |
| Paired peer, through layer 3 | The position finer than the intersection of three hexagons, one sixth of a hexagon | `min_interval_s` sets how fast it learns | That intersection, within hours to a day (Query budget) |
| Server operator, honest but curious | The positions in the equality test | Both sides checked each other's identity key, both use a native app, the operator controls no account paired with the user, and the application does not react to a match in a way the server sees | Which pairs test and when, when a device is online, the positions of layers 1 and 2, and every web client (Limitations) |
| Server operator that changes messages | Nothing in the equality test | Not applicable | It can shift A's value and test whether B is at another position. The protocol does not detect this (Limitations) |
| Server and peer together | Nothing in the equality test | Not applicable | Everything the peer learns, combined with everything the server sees |
| Active attacker in the network, also with a quantum computer | The keys of the exchange | Each side checked whom the identity key belongs to | A key that was swapped before anyone checked it |

## Problem

Every app that shows a distance to other people is a measuring device for their position. Someone who spoofs their own GPS position and queries the distance from three points can locate a person by trilateration. Researchers at KU Leuven obtained a nearly exact location this way for 6 of the 15 dating apps they studied (USENIX Security 2024).

The attacks need no vulnerability in the classic sense, only the normal API:

- **Exact trilateration:** The service shows the exact distance. Three queries from spoofed locations are enough.
- **Trilateration with rounded distances:** The service shows only rounded values. The attacker moves their own location step by step until the value flips, and knows the exact distance at that point.
- **Oracle trilateration:** The service shows only whether someone is nearby, for example through a distance filter. The attacker searches in three directions for the point where this signal flips.
- **Sorting:** A list sorted by distance reveals the distance even when no number is shown. The study shows this for Grindr.
- **Watching:** A single account queries the same person again and again from where it is, without moving. It sees every cell change and learns the cells of home and work and the times spent there. This needs no spoofed position and no trilateration.

The attacks only require that a service reveals distances or a proximity signal. The study names Tinder and LOVOO as services that prevent trilateration through grid snapping. So far, every application builds this protection itself. No reusable, audited library for it is known.

## Goals and threat model

Goal: A single query of layers 1 and 2 locates a device no more precisely than the cell the app deliberately reveals. The cell size is an app setting and can be set larger per region or device. Three things lie outside this goal. A cell change shows that a device is at a cell boundary (section Cell changes over time). An authorized peer in layer 3 narrows the location down to about 0.43 km² at the smallest side length (section Query budget). Someone who watches the cells of a device for weeks sees where it stays at night and during the day.

| Attacker | Capabilities | Protection by libproximity |
| --- | --- | --- |
| Foreign client | Any spoofed positions, many queries, scripts | Grid, distance bands, limits (layers 1 and 2) |
| Several fake accounts (Sybil) | Spreads queries across accounts | Limits per device and target, only partly (see Limitations) |
| Authorized peer | Knows the shared key, chooses the value it sends freely | Each run tells it only whether both are in the same cell. It needs no spoofed position to test any cell it likes, one guess per message from B. A malicious peer finds the cell of B in hours to a day, depending on the upload rate and what it already knows (section Query budget). Pairing is trust |
| Server operator, honest but curious | Sees all messages to the server | Only if both sides have checked the identity key of the other (section Checking identity keys) and use a native app, and no account paired with the user belongs to the operator. Then it learns nothing about the locations in the equality test as long as it colludes with neither side. It learns the result only if the application acts differently after a match (see Limitations). It sees which pairs test and when |
| Server and peer together | Share their knowledge | Not covered |
| Active attacker in the network, also with a quantum computer | Swaps public keys or impersonates the peer | Static keys are signed with ECDSA P-384 and ML-DSA-87. Both sides prove possession of their key. This protects only if each side has checked whom the identity key of the other belongs to, for example by comparing its fingerprint over another channel. Without that check, a server that delivers the keys can swap them and read along (see What the signature does not provide) |
| Record now, decrypt later | Stores the key exchange and attacks it with a future quantum computer | Key exchange with ML-KEM-1024, combined with ECDH on P-384 |

**What libproximity does not protect.** A peer that a user pairs with can find out the cell of that user, because it can test any cell it likes. Someone who sees the cell of a device over time, through layer 1 or through layer 3, learns where it stays at night and during the day. Both follow from what a proximity feature does and cannot be removed by cryptography. The library limits the rate and the duration (sections Query budget and Ratcheting the pair key). The application decides who may see whom. Showing a distance only to people who both agreed to it is the most effective protection.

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

The bindings for .NET, Kotlin, Swift, Node.js and WebAssembly wrap the same crate. The public interface uses only numbers, strings, byte arrays and opaque handles for secret keys, so every wrapper stays thin.

## Layer 1: Fixed grid and distance bands

Both positions are set to the centre of their cell before any distance is computed. The grid is fixed and the same for everyone. Repeated queries therefore always return the same result.

### Grid

Layer 1 uses the squares of the Military Grid Reference System (MGRS). The default is the 10 km squares. The application can switch to the 1 km squares. The standard has no other sizes between 1 km and 10 km. The standard for it is NGA.STND.0037, version 2.0.0, by the National Geospatial-Intelligence Agency. The grid is based on UTM coordinates in 60 zones, each 6 degrees of longitude wide, between 80 degrees south and 84 degrees north, with exceptions at southern Norway and Svalbard. The reference system is WGS 84. A square is named by the coordinate of its south-west corner, shortened to the required number of digits, for example `18SUJ2306` for a 1000-metre square. The standard shortens by truncation, not by rounding. For the USA, FGDC-STD-011-2001 defines the same grid as the U.S. National Grid.

The crate `geoconvert` converts latitude and longitude to UTM coordinates at run time. It is a translation of a part of GeographicLib to Rust and uses a Krüger series of order 6, not the JHS formulas from IOGP 373-7-2, section 3.2.3.1. The UTM parameters are the ones in Table 4 of that document: scale factor 0.9996 and false easting 500,000 m at the central meridian, false northing 0 m at the equator in the northern hemisphere and 10,000,000 m in the southern hemisphere. For WGS 84 the crate uses a = 6,378,137 m and 1/f = 298.257223563. The document gives the same value rounded to 1/f = 298.2572236.

The KU Leuven study supports the protection for such square grids: LOVOO uses cells of 1 × 1 km, Tinder cells of 1 × 1 mile. Both compute distances only from the cell coordinates, and according to the study exact trilateration is then no longer possible. Rounding the distance instead of the positions is not enough, because rounded distances can be trilaterated too.

### Distance

The distance is the great-circle distance between the centres of the two cells. For this, `geoconvert` converts the centres back to latitude φ and longitude λ.

```latex
d = 2R \arcsin\sqrt{\sin^2\frac{\varphi_B-\varphi_A}{2} + \cos\varphi_A\cos\varphi_B\,\sin^2\frac{\lambda_B-\lambda_A}{2}}, \qquad s = \min\{\, b_i \in B : d \le b_i \,\}
```

R is 6,378,137 m, the semi-major axis of WGS 84. The value holds for the sphere, not for the ellipsoid, and the band limits refer to this value. The formula is the same in both directions and does not depend on UTM zones or the hemisphere. Only the band s is shown, never d.

### Bands and order

The application sets the band limits B. The library ships no default values. The lowest limit must not be smaller than the cell size.

The library returns only the band. Within a band, the application must not sort by distance. The study shows for Grindr that sorting alone reveals the distance.

### What remains visible

An attacker can determine the cell of a device. The app reveals this precision deliberately. With the default that is 100 km². Where that is too coarse, the app can switch to the 1 km squares of the same grid. The library has no population data and cannot adapt the size per region. It therefore starts with the coarser level. The application decides per region whether it stays at 10 km or chooses 1 km. The default is the project's own definition.

### Cells at zone boundaries

According to the standard, the grid lines of each zone end at the zone boundary. The squares at the edge are clipped there. libproximity therefore merges them:

1. A square counts as complete if it lies entirely within its own zone and within the UTM range.
2. If a meridian cuts the square, the point counts toward the nearest complete square in the same row, in the direction of the central meridian.
3. If a parallel cuts the square, the point counts toward the nearest complete square in the same column, away from that parallel. This concerns the limits of the UTM range at 80 degrees south and 84 degrees north and the zone exceptions at 56, 64 and 72 degrees north.
4. If both apply, rule 2 comes first and rule 3 after it.

The cell identifier is computed from the south-west corner of the target square, not from the point. Every cell therefore has at least its full area in the grid, that is 100 km² at 10 km and 1 km² at 1 km. On the ground it is at least 99.7 percent of that, because the UTM scale differs slightly from the distance on the ground. This rule is the project's own definition. The standard does not prescribe it. The library rejects positions outside the UTM range.

### Cell changes over time

A change of cell shows that the device is close to a cell boundary at that moment. If the measured position flips back and forth at a boundary, an observer can take the boundary line as the location, and at a corner almost a point. `Grid::snap_sticky` therefore keeps the previous cell until the position lies more than a margin beyond the cell boundary. The application sets the margin, and there is no default value. It must be larger than the measurement error of the positioning.

This prevents the flipping, not the change itself. Someone who changes cells still reveals that they crossed a boundary. Narayanan et al. state the same for their grids and call it unavoidable. The margin is the project's own definition.

In addition, the library adopts a new cell only at fixed points in time. Time is divided into slots of equal length, and the number of a slot is the Unix time divided by the interval length, rounded down. Within a slot the cell stays as it is. Only the first position in a new slot can change it, and even then the margin applies. The slots are the same for all devices. The server's clock is authoritative.

An observer then learns only that the device crossed the boundary at some point during the last slot. The longer the interval, the further the device can be from the boundary by then. The application sets the interval length, and there is no default value. This rule is also the project's own definition.

`Grid::snap_sticky` returns a `StickyCell`: the cell together with the slot it was decided in. The first position of an account has no previous cell and gives its own cell. Layer 2 accepts only a `StickyCell` as a new position, and a query counts from the cell that layer 2 accepted last. The cell an account shows therefore changes at most once per slot, however often and from however many accounts it is queried, as long as the application passes the stored `StickyCell` back as the previous cell. Layer 2 cannot check that: a call without a previous cell gives a new cell at once. This bounds watching but does not prevent it. In the C ABI and the bindings a `StickyCell` is a stored state, and a bare cell reference is refused. The application can still build such a state itself, so the type keeps an application on the intended path and is no protection against the application.

## Layer 2: Limits against spoofed positions and query series

Grid and bands limit what a single query reveals. The limits restrict how many queries an attacker can combine. The `limits` module stores nothing itself: the app passes in the previous state and gets back a decision (`allow`, `degrade`, `deny`) and the new state.

| Rule | Detects | Default reaction |
| --- | --- | --- |
| Speed between two positions above a threshold | Jumps caused by GPS spoofing | The new position is ignored for a lockout period |
| Too many different own cells per hour | Probing of cell boundaries | Bands become coarser for this account |
| Too many queries on the same target from different cells | Targeted trilateration | The target appears without a distance for this account |
| Many accounts on one device or network query the same target | Sybil attacks | Signal to the app, no automatic block |

The reaction is quiet and comes without an error message. Someone who runs a control account of their own still detects the throttling. The library ships the rules without default values. The application must set every threshold, otherwise the library rejects the configuration. No standard exists for these rules. The speed rule follows the peer-reviewed approach MaxPace by Hallgren, Ochoa and Sabelfeld (IEEE CNS 2016), which limits proximity queries by the speed of the requester. The test suite shows whether the chosen values stop the attacks from the study.

## Layer 3: Private proximity test between two parties

Two parties who share their location with each other learn only whether they are close to each other. No standard is known for this task. Layer 3 therefore adopts a published, peer-reviewed protocol: the asynchronous private equality test with a server (protocol 2) by Narayanan, Thiagarajan, Lakhani, Hamburg and Boneh (NDSS 2011).

The paper reduces the proximity test to an equality test. Three hexagonal grids, offset against each other, cover the plane, and a separate test runs for each grid. Two parties count as close if they are in the same cell in at least one of the three grids. With only two grids there would be points where two directly adjacent parties are not detected.

Because the earth is not a plane, the paper divides it into strips of 1 degree of latitude each and lays out the grids flat within each strip. At the strip boundaries the cells do not line up. According to the paper, there is a small error probability there. The grid size is configurable. The paper names 10 m, 100 m and 1000 m as presets.

The paper does not define how a cell becomes a number, and shows the offset of the grids only as a figure. libproximity defines both itself:

1. **Strip:** t is the latitude in degrees, rounded down, plus 90. Layer 3 applies in the same range as layer 1, from 80 degrees south to below 84 degrees north. t is therefore between 10 and 173.
2. **Plane:** Within the strip, `x = R · cos(φ_m) · λ` and `y = R · (φ - φ_s)`, with angles in radians. φ\_s is the southern edge and φ\_m the middle of the strip, and λ lies between -π and π. R is 6,378,137 m, the semi-major axis of WGS 84.
3. **Grid:** The hexagons have a side length a of at least 1000 m and are pointy-topped. The centres are at `(√3 · a · (q + r/2), 1.5 · a · r)` for integers q and r. The second grid is shifted by `(0, a)`, the third by `(0, -a)`. The centres of each grid therefore lie on vertices of the other two.
4. **Cell:** A point belongs to the hexagon with the nearest centre. On a tie, the smaller r wins, then the smaller q. A hexagon that an edge of the strip cuts is not a cell of its own, because the piece inside the strip would be smaller than a hexagon. The hexagons of row r reach from a below their centres to a above them. A row is complete if the southern and the northern edge of the strip cut none of its hexagons. A point whose hexagon lies in another row counts toward the nearest complete row, and there toward the hexagon whose centre is nearest in the east-west direction. On a tie, the smaller q wins. If no row is complete, the lowest row counts that the southern edge does not cut. In the same way, a hexagon that the 180th meridian cuts counts toward the nearest hexagon of its row that lies entirely within the strip.
5. **Number:** `n = t · 2^24 + (r + 2) · 2^16 + (q + 32768)`. For a from 1000 m upward, `r + 2 < 256` and `q + 32768 < 65536` hold. So n is smaller than 180 · 2^24 and fits in 32 bits.

With this offset, the following holds in the plane of a strip: two points that are closer than `√3/2 · a` share a cell in at least one of the three grids. This is the same value the paper gives. It also holds for the merged cells at the edges of a strip. It does not hold across strip boundaries or across the 180th meridian. On the ground, the east-west scale deviates at the edge of a strip, by up to 8 percent at 84 degrees north.

A merged cell is larger than a hexagon. At the southern or northern edge of a strip it is up to `3.5 · a` high, where a hexagon is `2 · a` high. At the 180th meridian it is up to twice as wide. Two parties there count as close at somewhat larger distances. Merging the cut hexagons is the project's own definition.

```mermaid
sequenceDiagram
    participant A as Party A (asks), knows the chain key c_n
    participant S as Server, knows kB, not c_n
    participant B as Party B, knows c_n and kB
    Note over A,B: k1, k2 = F(c_n, …) · r = F(kB, …) · input: pair, direction, counter, grid, for r also the salt of the message · all values modulo p
    B->>S: 1. mB = r·(b + k1) + k2, direction, counter, grid, salt
    S->>A: 2. current counter of B
    A->>S: 3. mA = a + k1
    S->>A: 4. m = r·mA - mB, then the server deletes mB
    Note over A: 5. m + k2 = 0? Then same cell
    Note over B: B receives no message
```

*Private equality test after Narayanan et al., 5 steps. The server only computes with masked values.*

In the end, A learns only whether both are in the same cell. B receives no message, and of the locations the server sees only values that are masked with k1 and k2.

Prerequisites:

- **Keys:** A and B share the pair key `k_AB` (section Post-quantum security). The key exchange also returns the `pair_id`, the identifier of the pair. `k_AB` starts one key chain per direction, see Ratcheting the pair key. `c_n` is the chain key for counter value n. Each client also shares a key with the server. For B this is `k_B`. It is created by the same authenticated exchange that two parties run with each other. Only B and the server know `k_B`.
- **Number space:** Locations are 32-bit numbers, and p is the prime 2^32 + 15, that is 4,294,967,311. Both come from the paper. Each side rejects received values that are not smaller than p.
- **PRF:** F is HMAC-SHA-256 per FIPS 198-1. The input consists of the string `libproximity/v1/pet`, the `pair_id` (16 bytes), the direction (1 byte), the counter as a 64-bit number, and the number of the grid (1 byte). For r, the salt of the message (16 bytes) follows at the end. NIST SP 800-108 lists HMAC as a PRF. The paper itself uses AES as the PRF and only the counter as input.
- **Direction:** The byte is `0x00` when the responding side is the one that started the key exchange, otherwise `0x01`. Each direction has its own key chain and its own counter.
- **Salt:** B draws 16 random bytes for every `m_B` and sends them with it. The server keeps the salt with the `m_B` and uses it for r. The salt is not secret, and A does not need it.
- **Counter:** Each run consumes its own counter value. The three grids therefore need three runs with three counter values. A device creates one message per counter value, and the library refuses a second one. The server remembers the highest counter per pair and direction and rejects every value that is not larger.
- **Numbers from F:** The 32 bytes of F are split into two 128-bit numbers X1 and X2. `k1 = X1 mod p` and `k2 = X2 mod p`. For r, `r = (X1 mod (p - 1)) + 1`. This is how FIPS 186-5, Appendix A.4.1 prescribes it for values from 1 to n - 1. The 128 bits exceed the length of p by more than 64 bits, as the appendix requires. So r is never 0.

Flow, numbered as in the figure:

1. B's chain stands at `c_n`. B draws a salt, computes `(k1, k2)` from `F(c_n, …)` and r from `F(k_B, …)`, and creates `m_B = r·(b + k1) + k2`. B then advances the chain to `c_{n+1}` and deletes `c_n`. B sends `m_B` with direction, counter, grid number and the salt to the server. The server rejects the message if the counter is not larger than the last one.
2. A fetches the current counter from the server and aborts if A has already used it.
3. A advances its chain to `c_n`, computes k1 and k2, and sends `m_A = a + k1`.
4. The server computes r with the salt that came with `m_B`, answers with `m = r·m_A - m_B`, and deletes `m_B` in the same step. For each message from B there is exactly one answer. The server answers only while `m_B` is younger than the maximum age (section Server state).
5. A checks whether `m + k2 = 0` holds. If so, both are in the same cell, otherwise not. A then advances the chain to `c_{n+1}` and deletes `c_n`.

The paper shows the following properties for this protocol:

- It is secure as long as no two of the three parties collude. If the server colludes with one side, both learn the location of the other side.
- The server learns nothing about the locations, not even the result. The values `m_A` and `m_B` that it sees can be simulated with two random values.
- B learns nothing. Only A receives the result. For both directions the protocol runs twice.
- Each message from B is valid for exactly one run.
- Someone who lies about their own location can try guesses one at a time. For this, the paper refers to the limited query rate.
- If a party crosses a cell boundary, a nearby peer can observe that and infer closeness to the boundary. According to the paper, this cannot be eliminated.

The protocol needs no public-key cryptography. It needs only the PRF and arithmetic modulo p. According to the paper, the connection between client and server must use authenticated encryption. That is a duty of the application, because the library has no network code. TLS 1.3 per RFC 9846 with the hybrid group SecP384r1MLKEM1024 per RFC 10024 is recommended. The group cannot be enforced everywhere. In the browser, the application does not choose it. The three hexagonal grids are independent of the MGRS grid of layer 1.

### Deviations from the paper

The paper proves security for a single pair in which no two parties collude. It derives r from the counter alone, keeps one counter per pair, and lets only A check whether a counter is fresh. In a system with many pairs that is not enough:

- **Same r in two pairs:** Two peers of B with the same counter value obtain `r·(a - b)` and `r·(c - b)` with the same r. From these follow r and b. That is why r depends on more than the counter. The `pair_id` enters the PRF. If the application chose the `pair_id`, two colluding peers could ask for the same one, so the key exchange derives it from both identity keys and both messages of the exchange (section Authenticated key exchange). A `pair_id` of 128 bits would still leave a gap: a device starts two exchanges, and the two responders search for answers that give the same `pair_id` in both. That takes about 2^64 attempts. That is why a salt also enters r. B draws it itself for every message, and no peer can influence it. Two pairs of B therefore get different r, even if they carry the same `pair_id`. Two messages have the same salt only by chance, with a probability of 2^-128 for each two messages.
- **Two answers to one `m_B`:** A peer that sends two different `m_A` against the same `m_B` solves the same equations. That is why the server deletes `m_B` after one answer.
- **Both directions with the same counter:** The server would see `a + k1` and `b + k1` and therefore `a - b`. That is why the direction and a separate chain enter the PRF.
- **Two messages with one counter:** A device that masks two cells with the same k1 and k2 shows the server how far it moved. `m_A - m_A'` is `a - a'`. Two `m_B` with the same r would give the server, which knows r, `b - b'`. Every `m_B` has a salt of its own and therefore an r of its own, so k1 hides the difference of two of them. Three `m_B` at one counter leave one equation in the three cells, and that is enough when only a few cells are plausible. The server has seen the messages by then, so its counter check comes too late for this. That is why a chain gives one message per counter value. B's chain moves to the next counter value as soon as the message exists, so a second call uses a new k1 and k2. A's chain records that its counter is used, also in its exported form, and a second call fails with `StaleCounter`. After a network error the device sends the stored message again. The application stores the exported chain before it sends the message.
- **Old counter after a restore:** The library cannot see that a chain was copied. A device that starts from a backup with an old counter would use k1 and k2 again, and so would a second device with a copy of the chain. For B the salt covers one such repeat: two `m_B` with the same k1 and k2 tell the server nothing about the cells. A third one does, and for A there is no such protection. That is why the server rejects counters that do not increase. Such a device must not continue the old chain and runs a new key exchange.

These rules are the project's own definitions. The proof in the paper does not cover them.

### Binding to accounts

The messages of the equality test carry no authentication of their own. Someone who knows a `pair_id` and can submit messages for it could use up a stored `m_B` with a worthless `m_A`, or block a direction for good with the largest counter value. The library has no accounts and cannot prevent this. The application must bind every pair to its accounts:

- The server registers each `pair_id` with the two accounts of the pair and with the direction in which each of them responds. A `pair_id` belongs to one pair of accounts, and the server refuses to register it a second time.
- The server accepts a `ResponderMsg` or an `InitiatorMsg` only over the authenticated channel of the account that holds this role for this `pair_id` and direction. It gives the answer only to the account that asked.
- The server keeps one `PetServerState` per `pair_id` and direction.

How the server learns the `pair_id` is up to the application. A server that relays the key exchange can compute it from the two identity keys and the two messages, because all inputs are public. These rules are the project's own definitions.

### Server state

The server keeps one `PetServerState` per `pair_id` and direction. Each `m_B` gets one answer only if the server never answers twice from the same state. The library stores nothing, so the application must ensure this. Four cases break it:

- **Parallel requests:** Two requests read the same state and both answer. The state carries a revision number that every change raises. The application stores a new state only if the stored one still has the revision the call started from, and sends the answer only after that write succeeded.
- **Answer before the write:** If the answer goes out and the write then fails, the old state still holds `m_B`. The application writes first and answers afterwards.
- **Stale replica:** A replica that lags behind returns a state from before the last answer. The conditional write then fails, as long as it goes to the primary.
- **Rollback or restore:** A database that is rolled back or restored from a backup brings answered messages back, and the revision cannot show that. After a restore the application retires every pair whose state could have changed since the backup: it discards the state, refuses further messages for that `pair_id`, and both parties run a new key exchange.

The server also stores when each `m_B` arrived and answers it only up to a maximum age that the application sets. There is no default value. A peer therefore cannot test against an old position or save up messages: the state holds up to 32 open `m_B`, and without the limit A could work through them later in one burst. A restored state also yields nothing once its messages are older than this age. The revision, the arrival time and the maximum age are the project's own definitions.

### Query budget

A can test at most as often as B uploads messages, because each message from B allows exactly one answer. A chooses the value it sends freely. It needs neither to be near B nor to spoof a position, so every message from B is one guess at any cell. A city of 415 km² has about 160 cells per grid at a = 1000 m. Without any prior knowledge A needs on average about 80 rounds to hit the cell of B in one grid. At one round every 15 minutes that is about 20 hours, and much less if A already knows the area. After that, A follows B through the neighbouring cells.

The chain therefore carries a minimum interval that the application sets when it starts the chains. `responder_msg` refuses a second message in the same grid within this interval with `TooSoon`. B is the party this protects, so B's own clock is used. The application uploads on a fixed schedule and never because the position changed: messages after a cell change would show A, through the counters that the server reports, that B moved.

The budget slows down guessing but does not prevent it. A peer with spoofed positions of its own can narrow down the intersection of the three grids. For a = 1000 m this is a triangle of one sixth of a hexagon, about 0.43 km². Without the merging in step 4 of the cell definition, the pieces of cut hexagons would leave much smaller areas at every full degree of latitude. A sampled measurement for side lengths from 1000 m to 20 km found no area more than 7 percent below one sixth of a hexagon, and 7 percent is the tolerance of the sampling. Larger side lengths were not measured.

## Post-quantum security

The pair key `k_AB` must also hold against future quantum computers. Otherwise someone could record the key exchange today and break it later ("harvest now, decrypt later"). NIST IR 8547 describes this threat for key exchange. The table names the scheme for each building block and the standard it is based on.

| Building block | Scheme | Basis | Assessment |
| --- | --- | --- | --- |
| Post-quantum KEM | ML-KEM-1024 | FIPS 203 | Security category 5, the highest of the three levels. NIST recommends ML-KEM-768 as the default and the other levels for higher protection needs (IR 8547). The BSI recommends ML-KEM-768 and ML-KEM-1024 (TR-02102-1). |
| Classical component | ECDH on the curve P-384 | NIST SP 800-56A Rev. 3, SP 800-186 | Not quantum-safe. 192 bits of classical security according to SP 800-186. Approved by NIST for key exchange. RFC 10024 combines P-384 with ML-KEM-1024 for TLS 1.3. |
| Combiner | One-step key derivation with SHA3-256 | NIST SP 800-227 equation 15, SP 800-56C Rev. 2, FIPS 202 | According to NIST, preserves IND-CCA security if at least one component is IND-CCA secure and the hash function is modelled as a random oracle. |
| Authenticated exchange | Static and ephemeral KEM keys | NIST SP 800-227, section 5.2.5 | Both sides are authenticated. NIST states weak forward secrecy for the scheme. |
| Signature of the static keys | ML-DSA-87 and ECDSA P-384 with SHA-384 together | FIPS 204, FIPS 186-5, FIPS 180-4, BSI TR-02102-1 section 5.3.4 | ML-DSA-87 has security category 5. The BSI recommends post-quantum signatures only together with a classical signature and names ECDSA as a classical scheme. |
| Key confirmation | HMAC-SHA-256 with a dedicated confirmation key | NIST SP 800-227 section 4.4 and Appendix C.1, FIPS 198-1 | Approved for security strengths from 128 to 256 bits according to SP 800-227 |
| PRF in the equality test and ratchet of the pair key | HMAC-SHA-256 | NIST SP 800-108, FIPS 198-1, FIPS 180-4 | Symmetric |
| Random numbers | Generator of the operating system | FIPS 203, FIPS 204 | Both standards require an approved generator with 256 bits of security strength. Whether the generator of the operating system is approved depends on the platform. |
| Transport to the server | Authenticated encrypted channel, recommended TLS 1.3 with SecP384r1MLKEM1024 | RFC 9846, RFC 10024 | Hybrid |
| Release signature | ML-DSA-87 and ECDSA P-384 in a separate signature file | FIPS 204, FIPS 186-5 | The BSI recommends post-quantum signatures for update paths in products with a lifetime beyond 2030. |

For the symmetric building blocks, NIST IR 8547 states: all NIST-approved symmetric schemes with at least 128 bits of classical security meet at least security category 1 by current assessment. The BSI advises 256-bit keys for symmetric encryption where long-term protection is needed. libproximity uses 256-bit keys for HMAC throughout. NIST no longer permits any quantum-vulnerable scheme, including ECDH and ECDSA, after 2035 (IR 8547).

The classical curve is P-384. In TR-02102-1, Table B.3, the BSI lists Brainpool curves such as brainpoolP384r1 (RFC 5639). A variant with it is not part of this design, because it doubles the audit surface and the crate `bp384` documents no ECDH. Every message with keys or signatures carries a suite byte, so another suite remains possible later. For TLS 1.3, the BSI also recommends the group secp384r1 in TR-02102-2 (version 2026-01).

### Keys of a party

- **Identity key:** a signature key pair of ECDSA P-384 and ML-DSA-87. It serves only this hybrid signature. The BSI requires that key material for hybrid signatures is not used for anything else.
- **Static KEM key:** ECDH P-384 and ML-KEM-1024. The party signs it with its identity key. This signature takes the role of the certificate in SP 800-227.
- **Ephemeral KEM keys:** They are valid for one exchange and are deleted afterwards.

A signature is valid only if both component signatures are valid. The BSI recommends this combination because the hybrid signature then stays secure as long as one of the two schemes is secure. ML-DSA runs in the "hedged" variant and without pre-hashing. FIPS 204 specifies both as the default, and the BSI recommends it. ECDSA runs per FIPS 186-5 with SHA-384 in the deterministic variant from section 6.3.2. The ECDSA signature therefore does not depend on random values. The standard requires that hash function and curve reach the required security strength, and recommends the same strength for both.

For the validity period, the upper limits from NIST SP 800-57 Part 1, Table 1 apply. There, an identity key is a private signature key and is valid for 1 to 3 years. A static KEM key is a private static key-agreement key and is valid for 1 to 2 years. An ephemeral key is valid for exactly one exchange. libproximity treats the key chains from the pair key like a symmetric master key. After about 1 year, a new exchange replaces them. This mapping is the project's own classification. The application may set shorter periods. Start and expiry are stated in the signed key and are covered by the signature. The library rejects expired keys. The application must handle revocation before expiry. The SHA-384 value of the signed key serves as its identifier for that.

### Composite KEM

Every KEM step uses a composite KEM per NIST SP 800-227, section 4.6.1. The classical half is ECDH as a KEM, as SP 800-227 describes it in section 5.1.1. The public key `ek_E` is a P-384 point. The ciphertext `c_E` is the ephemeral public point of the encapsulating side. The secret `K_E` is the x-coordinate of the shared point (SP 800-56A, section 5.7.1.2). The second half is ML-KEM-1024 with `ek_M`, `c_M` and `K_M`. The shared secret results from the one-step key derivation in SP 800-56C with SHA3-256:

```latex
K = \operatorname{SHA3-256}\big(\texttt{0x00000001} \,\|\, K_E \,\|\, K_M \,\|\, c_E \,\|\, c_M \,\|\, ek_E \,\|\, ek_M \,\|\, \text{domain\_sep}\big)
```

The leading 32-bit counter belongs to the derivation per SP 800-56C. All inputs have fixed lengths. `domain_sep` is the string `libproximity/v1/P384-MLKEM1024/SHA3-256`. ECDH comes first, as in RFC 10024 for SecP384r1MLKEM1024. According to SP 800-56C, SHA3-256 covers security strengths up to 256 bits in this derivation.

In SP 800-227, NIST states that the simple combiner KDF(K1, K2), which uses only the two secrets, does not preserve IND-CCA security, regardless of the KDF. FIPS 203 also warns that a combined KEM with ML-KEM as a component can lose IND-CCA2 security. That is why ciphertexts and public keys enter the computation. SP 800-227, section 4.6.2, names this combiner as an example that preserves IND-CCA security if at least one of the two KEMs is IND-CCA and the hash function is modelled as a random oracle. For the proof it cites Giacon, Heuer and Poettering (PKC 2018), whose combiner does not include the public keys. The BSI recommends the same combiner in TR-02102-1.

### Authenticated key exchange

The exchange follows the example for mutually authenticated key exchange in NIST SP 800-227, section 5.2.5. Key confirmation per section 4.4 is added, which NIST names there as a possible addition. The same exchange runs between a client and the server to create the server key for layer 3. A purpose byte in `transcript` separates the two uses.

1. A and B exchange their signed static keys. Each side verifies both signatures of the other and aborts on an error.
2. A generates an ephemeral KEM key `ek`. A encapsulates to B's static key and obtains `K_B` and `c_B`. A sends `ek` and `c_B`.
3. B encapsulates to `ek` and obtains `K` and `c`. B encapsulates to A's static key and obtains `K_A` and `c_A`. B decapsulates `c_B`. B sends `c` and `c_A`.
4. A decapsulates `c` and `c_A`.
5. Both compute the hash `transcript` of the exchange and derive 64 bytes from the three secrets, again with the one-step derivation from SP 800-56C and SHA3-256.
6. B sends `HMAC-SHA-256(KC_Key, MAC_Data)` with the label `KC_1_D`. A answers with the label `KC_2_E`.

```latex
\mathit{KC\_Key} \,\|\, k_{AB} = \operatorname{KDF}\big(Z = K \,\|\, K_A \,\|\, K_B,\;\; \mathit{FixedInfo} = \text{ake\_sep} \,\|\, \text{transcript},\;\; L = 512\big)
```

`ake_sep` is the string `libproximity/v1/AKE/P384-MLKEM1024/SHA3-256`. It deliberately differs from `domain_sep`, so the two derivations never have the same input.

`transcript` is `SHA3-256(pair_sep ‖ purpose ‖ IdentityKey_A ‖ IdentityKey_B ‖ InitMsg ‖ RespMsg')` and has 32 bytes. `pair_sep` is the string `libproximity/v1/pair`, and `RespMsg'` is the `RespMsg` without its HMAC field. `purpose` is one byte: `0x01` for an exchange between two parties and `0x02` for an exchange between a client and the server. The messages do not carry it. Each side names the purpose itself, and if the two sides name different ones, they derive different keys and the key confirmation fails. All inputs have fixed lengths. The pair key therefore depends on the purpose, on both identity keys and on both messages. The `pair_id` is the identifier of the pair. It consists of the first 16 bytes of `transcript`. A contributes a fresh ephemeral key and a fresh ciphertext, B two fresh ciphertexts, so neither side sets the value alone. The exchange returns the `pair_id` together with the pair key. This derivation is the project's own definition.

The first 32 bytes are the confirmation key `KC_Key`, the second 32 bytes the pair key `k_AB`. SP 800-227 specifies this order in section 4.4.2. `KC_Key` serves only the confirmation and is deleted afterwards, as the standard requires.

`MAC_Data` follows the format in section 4.4.1: the label, the identity keys of both sides, and the ephemeral values of both sides. The ephemeral value of A is the whole `InitMsg`, that of B the whole `RespMsg` without its HMAC field. B carries the label for the decapsulating side, because B decapsulates the first ciphertext. A carries the label for the encapsulating side. SP 800-227 names exactly these two labels for a bilateral confirmation.

A side proves possession of its static key by being able to decapsulate the ciphertext addressed to it. Only then is its key confirmation correct. The ephemeral key is deleted after the exchange (SP 800-227, requirement RS6).

### Ratcheting the pair key

If `k_AB` stayed unchanged for a year, someone who records the server's messages and later captures a device could evaluate all old runs. The pair key is therefore used only once, to start one chain per direction, and is then deleted:

```latex
c_0 = \operatorname{HMAC}\big(k_{AB},\; \text{libproximity/v2/chain} \,\|\, \text{pair\_id} \,\|\, \text{direction} \,\|\, \text{side\_m}\big), \qquad c_n = \operatorname{HMAC}\big(c_{n-1},\; \text{libproximity/v2/step}\big)
```

HMAC is HMAC-SHA-256. As soon as `c_n` is computed, the device deletes `c_{n-1}`. No earlier chain key can be computed from `c_n` as long as HMAC is a PRF. B advances its chain as soon as it has created `m_B`, and A as soon as it has read the answer of the server. After a finished run neither device holds `c_n`. If no answer reaches A, A keeps `c_n` until it advances the chain for a later run. If A skips counter values, A advances the chain by several steps. A step to the counter value at which the chain already stands changes nothing, as long as that value has not given its message. The largest 64-bit counter value is never used, so the step after a run always exists. The chain is the project's own definition. The server key `k_B` is not ratcheted.

`side_m` is the side length of the hexagons as u32. Both sides must use the same value. If they do not, their masks differ and every run reads "not in the same cell". A wrong setting therefore never produces a false match. The chain stores `side_m` and computes the cell of a position itself, so the application never passes a cell number.

A chain has an end. The application sets `not_after` when it starts the chains, at most 30 days later. After that `responder_msg` and `initiator_msg` fail with `Expired`, and the two parties run a new key exchange, which gives a new `k_AB`, a new `pair_id` and new chains. A stolen chain key ignores this limit, because its holder can compute the HMAC itself. The limit works because the honest side stops using the old chain. The device deletes the old chains only after the new exchange is confirmed, so an aborted exchange cannot cut the pair off. The server retires the old `pair_id` and never registers it again. The server key `k_B` is renewed on the same schedule with an exchange of purpose `Server`.

The application stores chains and secret keys so that they cannot leave the device: on iOS in the keychain with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, on Android encrypted with a key from the Android Keystore and excluded from backups. Then no backup and no second device continues a chain. After a change of device the parties pair again.

The end, the minimum interval and the time of the last message per grid are local to the chain and not part of the derivation. The clocks and settings of the two sides may differ.

### Obligations from the standards

- Before the library encapsulates to a foreign ML-KEM key, it checks the key per FIPS 203, section 7.2. Before each decapsulation it checks the ciphertext per section 7.3. If a check fails, the call aborts with an error.
- The library fully validates every received P-384 point per SP 800-56A, section 5.6.2.3.3. RFC 9846 and RFC 10024 require this check for TLS.
- Random values need a generator with at least 256 bits of security. FIPS 203 requires this for ML-KEM-1024 and FIPS 204 for ML-DSA-87. libproximity takes them from the generator of the operating system, see section Random numbers.
- Intermediate values are deleted as soon as they are no longer needed (FIPS 203, section 3.3).
- ML-KEM does not report a wrong ciphertext as an error. FIPS 203 forbids outputting the internal rejection signal in any form. Whether both sides have the same key only shows in the key confirmation.
- According to FIPS 204, the context of an ML-DSA signature may be at most 255 bytes long. libproximity sets it to `libproximity/v1/bundle`. For ECDSA, the same string stands at the start of the signed message.

### Random numbers

FIPS 203 and FIPS 204 require random values from an approved generator with at least 256 bits of security strength. libproximity takes every random value directly from the generator of the operating system: key generation, encapsulation, ML-DSA signatures and the salts of the equality test. ECDSA signs deterministically and needs no random value. The library keeps no generator state of its own, so a fork or a restored VM snapshot cannot duplicate one inside it.

If the operating system delivers no random values, the call fails with `RandomFailure`. One call differs: the crate `ml-kem` accepts only a generator that cannot fail, so a failure during the ML-KEM encapsulation is a panic. The C ABI returns `Internal` for it, and WebAssembly traps. The library draws the ECDH value of the same encapsulation first and with error handling, so a generator that is down fails there.

The vendors document the following about their generators:

| Platform | Interface | Vendor statement |
| --- | --- | --- |
| Windows | `ProcessPrng` | For `BCryptGenRandom`, Microsoft names CTR\_DRBG per NIST SP 800-90. The Cryptographic Primitives Library of Windows 11 22H2 has the FIPS 140 certificate CMVP #5410, and its algorithm list names "Counter DRBG". |
| macOS, iOS | `CCRandomGenerateBytes` | Apple describes the kernel's generator as derived from Fortuna and designed for 256 bits. According to Apple, the corecrypto modules have been validated under FIPS 140-3 since 2020. Apple's page on the validation says nothing about the random number generator. |
| Linux, Android | System call `getrandom` | The manual pages name no standard. |
| Browser | `Crypto.getRandomValues` | The W3C specification requires cryptographically secure random bytes. It names no standard and no lower bound for the entropy. |

A formal approval requires a generator that is validated against the SP 800-90 series and FIPS 140. A documented indication of that exists only for Windows.

### What the signature does not provide

The signature binds the static KEM key to an identity key, also against an attacker with a quantum computer. libproximity cannot know who an identity key belongs to. SP 800-227 requires a trusted party for this, or a proof of possession together with verification of the real identity. That remains the application's task. A server that delivers the identity keys can otherwise give each side a key of its own, run the exchange with both, and obtain both pair keys. With the chain keys and r it then computes the cells of both sides.

### Checking identity keys

Two ways let people detect a swapped key. In person, one device shows a QR code with `IdentityKey::fingerprint`, the SHA-384 value of its identity key (48 bytes), and the other scans it and compares it with the fingerprint of the key it holds. At a distance, both read out or compare the safety number from `identity::safety_number`, 60 digits that are the same on both sides.

For each identity key: `h_1 = SHA-512("libproximity/v1/safety-number" ‖ fp)` and `h_i = SHA-512(h_{i-1} ‖ fp)` up to `h_5200`, where fp is the fingerprint. The first 30 bytes of `h_5200` form six numbers of 5 bytes each, big-endian. Each is reduced modulo 100,000 and written with five digits. The two strings of 30 digits are sorted as text and joined.

30 digits per key hold about 99 bits. Someone who wants a key of their own with the same digits must try about 2^99 keys, each with 5200 hash steps. A short code of 4 to 8 digits would not hold: the attacker can generate keys until the digits match. The construction follows the numeric fingerprint of Signal (libsignal, `fingerprint.rs`). It hashes the fingerprint instead of the key and no account identifier, because the library has no accounts. It is the project's own definition and not compatible with Signal.

The application stores the identity key of each contact after the check. If the key of a contact changes, it stops the pairing until the new key is checked.

### Existing channel as an alternative

If the application already has an end-to-end encrypted channel, a device can send `k_AB` over it as 32 random bytes. The key is then as well protected as that channel. No exchange derives the `pair_id` in this case. The sending device draws 16 random bytes for it and sends them along. A `pair_id` that the sender picks on purpose does not weaken the equality test, because r also depends on the salt that the responding device draws for every message (see Same r in two pairs). For the Signal protocol with PQXDH, the specification (revision 3) says this means: protection against "harvest now, decrypt later", but no quantum-safe authentication and no protection against active attackers with a quantum computer.

### Release signature

The documentation of the package registries names no post-quantum signatures. NuGet requires an RSA certificate with at least 2048 bits, npm signs through Sigstore, and Maven Central requires GPG/PGP. Every libproximity release therefore also gets a signature file. It contains an ECDSA P-384 and an ML-DSA-87 signature over the SHA-384 checksums of all package files. Both signatures must be valid. The release workflow publishes nothing if the release key is missing or the signature does not verify. The public release key is in the source code repository and also in a second place that is independent of it. Otherwise someone who takes over only the repository could swap code and key at the same time. The secret release key is a secret of the release workflow. Someone who gains administrator rights on the repository can change the rules that protect it and sign with the real key. The signature does not protect against that.

### Implementations in Rust

The table shows Rust crates for each scheme and what their documentation says about them.

| Scheme | Crate | Status according to the documentation |
| --- | --- | --- |
| ML-KEM-1024 | `ml-kem` 0.3.7 | FIPS 203 final, never independently audited. |
| ECDH and ECDSA on P-384 | `p384` 0.14.0 | Features `ecdh` and `ecdsa`. Never independently audited. One arithmetic core comes from the formally verified fiat-crypto. |
| ML-DSA-87 | `ml-dsa` 0.1.3 | FIPS 204 final, never independently audited. The documentation does not mention the context or the "hedged" variant. |
| SHA-2, SHA-3 and HMAC | `sha2` 0.11, `sha3` 0.12.0, `hmac` 0.13.0 | No statement about audits |
| MGRS and UTM | `geoconvert` 1.0.2 | Translation of a part of GeographicLib to Rust |
| Erasing secrets | `zeroize` 1.9.2 | Erases memory in a way that the compiler does not remove the step |
| Random values | `getrandom` 0.4.4 | Calls the operating system's source and prefers to abort rather than return insecure values |

No crate is designated as a validated cryptographic module, as SP 800-227 presupposes for secure use. Where a crate does not document a requirement, such as the context for ML-DSA or deterministic ECDSA, the implementation must meet and test it itself.

## Attack test suite

The `harness` test suite attacks a location API the way an attacker would. For each scenario it places the test account on several positions within the same cell, one after the other, and repeats the attack. A scenario passes if all answers of the API stay the same. The attacker then cannot tell anything apart within the cell.

The suite also reports the error of the estimated position in metres. That is a measurement, not a criterion. The cell is deliberately visible, and someone who guesses its centre is at most 707 m off with a 1 km edge length.

| Scenario | Procedure |
| --- | --- |
| Exact trilateration | Three or more spoofed positions, intersection of the distance circles |
| Oracle search | Move the own position step by step until the band flips, join the boundaries into an area |
| Repetition | Send the same query many times. The answer must not change |
| Sorting | Move the own position and watch the order of the list |
| Cell change | Let the test account flip at a cell boundary and watch the changes |
| Slow probing | The same attacks, spread over hours and days to get under the limits |
| Sybil | The same attacks, spread over several accounts |

The estimate follows the definitions of the KU Leuven study. From three positions P and the distances D, the location results as the intersection of the three circles with radius D around P. For rounded values and for the proximity signal, the suite first searches for the points where the value flips and computes with the distance known there.

The app provides an adapter with two functions: set the own position, and query a distance or a list. The suite runs as a command-line tool and as a CI step.

A reference application in the repository (`tests/harness_reference.rs`) runs the suite in CI. It uses the 10 km grid, the bands 10, 25, 50 and 100 km, 70 m/s with a lockout of 600 s, 6 cells per hour, 3 own cells per target in 24 hours, and 2 accounts per origin per hour. All seven scenarios pass. Trilateration lands 5,675 m from the test position, which is inside the cell. The same suite against an application that returns exact distances fails every scenario and locates the test account to 35 m. These values are an example and no recommendation. The suite checks that answers stay the same within a cell. It does not repeat the measurements of the KU Leuven study against real apps.

The suite may only run against your own systems or with the operator's permission, and only with your own test accounts. Findings in third-party apps go to the operator first through responsible disclosure.

## Interfaces

The interfaces have three levels: the Rust API, a stable C ABI for all bindings, and a versioned message format for everything that goes over the network.

### Rust API

```rust
// grid (layer 1, MGRS)
Grid::mgrs(precision_m: u32) -> Result<Grid, Error>      // 1000 or 10000, Grid::default() uses 10000
Grid::snap(&self, p: LatLng) -> Result<Cell, Error>      // merges clipped squares
Grid::snap_sticky(&self, prev: Option<&StickyCell>, p: LatLng, margin_m: u32, at_unix_s: u64, interval_s: u32) -> Result<StickyCell, Error>  // change only in a new time slot and beyond the margin, None for the first position
StickyCell::cell(&self) -> &Cell, StickyCell::slot(&self) -> u64
StickyCell::to_bytes(&self) -> Vec<u8>, StickyCell::from_bytes(bytes: &[u8]) -> Result<StickyCell, Error>
Cell::reference(&self) -> String        // e.g. "18SUJ2306", the only thing the app stores
Cell::from_reference(reference: &str) -> Result<Cell, Error>   // only a reference that snap returns, a clipped square is Malformed
Cell::center(&self) -> GridPoint        // zone, easting, northing in metres

// bands: no default values
Bands::new(upper_limits_m: &[u32]) -> Result<Bands, Error>
Bands::between(&self, a: &Cell, b: &Cell) -> Result<Band, Error>   // InvalidConfig if the lowest limit is below the cell size or the cells differ in size, Internal if a cell centre cannot be converted

// limits: stateless, no default values, the app stores LimitState and SybilState
LimitPolicy::new(config: LimitConfig) -> Result<LimitPolicy, Error>
check_move(p: &LimitPolicy, s: &LimitState, to: &StickyCell, at_unix_s: i64) -> (Decision, LimitState)   // only a cell from snap_sticky
check_query(p: &LimitPolicy, s: &LimitState, target: TargetId, at_unix_s: i64) -> (Decision, LimitState)   // from the cell check_move accepted last, deny without one
check_sybil(p: &LimitPolicy, s: &SybilState, account: AccountId, at_unix_s: i64) -> (bool, SybilState)   // one SybilState per target and device or network, true is the signal
LimitState::to_bytes(&self) -> Vec<u8>, LimitState::from_bytes(bytes: &[u8]) -> Result<LimitState, Error>   // SybilState likewise, empty input is a new state

// identity: ECDSA + ML-DSA-87, only for the hybrid signature
identity::generate() -> Result<(IdentityKey, IdentitySecret), Error>
identity::sign_bundle(id: &IdentitySecret, bundle: &PublicBundle,
                      not_before_unix_s: u64, not_after_unix_s: u64) -> Result<SignedBundle, Error>
identity::verify_bundle(id: &IdentityKey, signed: &SignedBundle, now_unix_s: u64) -> Result<PublicBundle, Error>
IdentityKey::fingerprint(&self) -> [u8; 48]   // SHA-384 of the identity key, compared over another channel
identity::safety_number(own: &IdentityKey, peer: &IdentityKey) -> String   // 60 digits, the same on both sides
IdentitySecret::export(&self) -> Zeroizing<Vec<u8>>, IdentitySecret::from_bytes(bytes: &[u8]) -> Result<IdentitySecret, Error>

// pairing::kem: ECDH + ML-KEM-1024, derivation per SP 800-56C
kem::keypair() -> Result<(PublicBundle, SecretBundle), Error>
SecretBundle::export(&self) -> Zeroizing<Vec<u8>>, SecretBundle::from_bytes(bytes: &[u8]) -> Result<SecretBundle, Error>

// pairing::ake: authenticated exchange per SP 800-227, section 5.2.5
// applies between two parties and between client and server
// Purpose::Peer or Purpose::Server, both sides name the same one
ake::start(purpose: Purpose, own: &SecretBundle, own_signed: &SignedBundle, own_id: &IdentityKey, peer_id: &IdentityKey,
           peer: &SignedBundle, now_unix_s: u64) -> Result<(InitState, InitMsg), Error>                       // A
ake::respond(purpose: Purpose, own: &SecretBundle, own_signed: &SignedBundle, own_id: &IdentityKey, peer_id: &IdentityKey,
             peer: &SignedBundle, msg: &InitMsg, now_unix_s: u64) -> Result<(RespState, RespMsg), Error>      // B
ake::finish(state: InitState, msg: &RespMsg) -> Result<(PairKey, PairId, ConfirmMsg), Error>   // A, the pair_id comes from the exchange
ake::confirm(state: RespState, msg: &ConfirmMsg) -> Result<(PairKey, PairId), Error>           // B
PairKey::from_bytes(k: [u8; 32]) -> PairKey   // k_AB from an existing channel

// pairing::pet: equality test after Narayanan et al., protocol 2, with the deviations from layer 3
pet::chains(k_ab: PairKey, pair_id: PairId, side_m: u32, not_after_unix_s: u64, min_interval_s: u32, now_unix_s: u64)
    -> Result<(ChainKey, ChainKey), Error>                            // consumes k_AB, one chain per direction, at most 30 days
ChainKey::not_after_unix_s(&self) -> u64                              // end of the chain
ChainKey::advance(&mut self, to_ctr: u64) -> Result<(), Error>        // deletes the old chain keys, on an error the chain stays as it was
ChainKey::export(&self) -> Zeroizing<Vec<u8>>, ChainKey::from_bytes(bytes: &[u8]) -> Result<ChainKey, Error>   // keeps a chain across restarts
pet::responder_msg(chain: &mut ChainKey, k_srv: &PairKey, grid: u8, p: LatLng, now_unix_s: u64)
    -> Result<ResponderMsg, Error>                                    // B, then advances the chain by one step, TooSoon within the minimum interval
pet::initiator_msg(chain: &mut ChainKey, grid: u8, p: LatLng, now_unix_s: u64)
    -> Result<InitiatorMsg, Error>                                    // A, one message per counter
pet::server_store(s: &PetServerState, b: &ResponderMsg, at_unix_s: u64) -> Result<PetServerState, Error>   // server, rejects old counters, keeps the time of arrival
pet::server_eval(k_srv: &PairKey, s: &PetServerState, a: &InitiatorMsg, at_unix_s: u64, max_age_s: u32)
    -> Result<(ServerMsg, PetServerState), Error>                                                    // server, consumes m_B, Expired beyond max_age_s
PetServerState::revision(&self) -> u64                                                               // raised by every change, for the conditional write
PetServerState::to_bytes(&self) -> Vec<u8>, PetServerState::from_bytes(bytes: &[u8]) -> Result<PetServerState, Error>   // empty input is a new state
pet::finish(chain: &mut ChainKey, grid: u8, m: &ServerMsg) -> Result<bool, Error>                     // A, a result advances the chain by one step

// release: verify the signature file of a release
release::verify(checksums: &[u8], signature: &ReleaseSignature, key: &IdentityKey) -> Result<(), Error>
```

The server stores `PetServerState` per `pair_id` and direction and accepts messages only from the account that holds the role (section Binding to accounts). The application stores the state that `server_eval` returns before it sends the answer, and only if the stored state still has the revision the call started from (section Server state). Otherwise two answers to the same `m_B` can be forced.

`responder_msg` advances the chain by one step and deletes the chain key of the run. The message cannot be created again, so B keeps it until it is sent. `initiator_msg` marks the counter of the chain as used. A second call at the same counter fails with `StaleCounter`, whatever the grid. `finish` advances the chain by one step when it returns a result. On an error the chain stays as it was. A device that keeps its chains across restarts stores the exported chain after the call and before it sends the message.

`start` and `respond` first verify both signatures of the other side and then the keys per FIPS 203 and SP 800-56A. Every step can fail. B receives the pair key and the `pair_id` only when A's confirmation is correct.

Secret types (`PairKey`, `SecretBundle`) erase their memory when they go out of scope and cannot be printed or serialized, except through an explicit export function.

### C ABI

All bindings call the same C functions. Every function returns a status code, data flows through byte buffers, and the library frees its own memory itself. A secret key crosses the C ABI as the opaque handle `lp_secret`: the secret of an identity key, the secret of a KEM key pair, and the pair key or server key. Its bytes leave the library only through `lp_secret_export`. `lp_ake_finish` and `lp_ake_confirm` return the agreed key as such a handle, and `lp_pet_chains` takes the key out of it. A panic inside the library does not end the calling process: the function returns `Internal`. On a target that cannot unwind, such as WebAssembly, a panic becomes a trap: the call throws a `WebAssembly.RuntimeError` and does not return `Internal`. The instance stays loaded and still accepts calls, but the library gives no guarantee for its state after a trap. The application must discard the instance and load a new one.

```c
typedef struct { uint8_t *ptr; size_t len; } lp_buffer;
typedef struct lp_ake_state lp_ake_state;   /* opaque, contains secret values */
typedef struct lp_chain lp_chain;           /* opaque, chain key of one direction */
typedef struct lp_secret lp_secret;         /* opaque, a secret key, erased when freed */

int32_t lp_grid_snap(uint32_t precision_m, double lat, double lng, lp_buffer *cell_ref_out);   /* default of the bindings: 10000 */
int32_t lp_grid_snap_sticky(uint32_t precision_m, const uint8_t *prev, size_t prev_len, double lat, double lng,   /* prev: a StickyCell, empty for the first position */
                            uint32_t margin_m, uint64_t at_unix_s, uint32_t interval_s, lp_buffer *sticky_out, lp_buffer *cell_ref_out);
int32_t lp_bands_between(const uint32_t *limits_m, size_t n,
                         const char *cell_ref_a, const char *cell_ref_b, uint8_t *band_out);

/* kind: 1 identity secret, 2 KEM secret, 3 pair key or server key (32 bytes) */
int32_t lp_secret_import(uint8_t kind, const uint8_t *secret, size_t secret_len, lp_secret **secret_out);
int32_t lp_secret_export(const lp_secret *secret, lp_buffer *secret_out);
void    lp_secret_free(lp_secret *secret);

int32_t lp_identity_generate(lp_buffer *public_out, lp_secret **secret_out);
int32_t lp_identity_sign_bundle(const lp_secret *id_secret, const uint8_t *bundle, size_t bundle_len,
                                uint64_t not_before_unix_s, uint64_t not_after_unix_s, lp_buffer *signed_out);
int32_t lp_identity_verify_bundle(const uint8_t *id_public, size_t id_len,
                                  const uint8_t *signed_bundle, size_t signed_len, uint64_t now_unix_s);
int32_t lp_identity_fingerprint(const uint8_t *id_public, size_t id_len, uint8_t fingerprint_out[48]);
int32_t lp_identity_safety_number(const uint8_t *own_id, size_t own_len, const uint8_t *peer_id, size_t peer_len,
                                  lp_buffer *number_out);   /* 60 ASCII digits, NUL-terminated */

int32_t lp_kem_keypair(lp_buffer *public_out, lp_secret **secret_out);

/* purpose: 1 between two parties, 2 between a client and the server */
int32_t lp_ake_start(uint8_t purpose, const lp_secret *own_secret, const uint8_t *own_signed, size_t own_signed_len,
                     const uint8_t *own_id, size_t own_id_len,
                     const uint8_t *peer_id, size_t peer_id_len, const uint8_t *peer_signed, size_t peer_signed_len,
                     uint64_t now_unix_s, lp_ake_state **state_out, lp_buffer *init_msg_out);
int32_t lp_ake_respond(uint8_t purpose, const lp_secret *own_secret, const uint8_t *own_signed, size_t own_signed_len,
                       const uint8_t *own_id, size_t own_id_len,
                       const uint8_t *peer_id, size_t peer_id_len, const uint8_t *peer_signed, size_t peer_signed_len,
                       const uint8_t *init_msg, size_t init_len, uint64_t now_unix_s,
                       lp_ake_state **state_out, lp_buffer *resp_msg_out);
int32_t lp_ake_finish(lp_ake_state *state, const uint8_t *resp_msg, size_t resp_len,
                      lp_secret **key_out, uint8_t pair_id_out[16], lp_buffer *confirm_msg_out);
int32_t lp_ake_confirm(lp_ake_state *state, const uint8_t *confirm_msg, size_t confirm_len,
                       lp_secret **key_out, uint8_t pair_id_out[16]);
void    lp_ake_state_free(lp_ake_state *state);

int32_t lp_pet_chains(lp_secret *k_ab, const uint8_t pair_id[16], uint32_t side_m, uint64_t not_after_unix_s,
                      uint32_t min_interval_s, uint64_t now_unix_s, lp_chain **dir0_out, lp_chain **dir1_out);  /* takes the key out of k_ab */
int32_t lp_pet_chain_advance(lp_chain *chain, uint64_t to_ctr);
int32_t lp_pet_chain_export(const lp_chain *chain, lp_buffer *chain_out);
int32_t lp_pet_chain_import(const uint8_t *chain_bytes, size_t chain_len, lp_chain **chain_out);
void    lp_pet_chain_free(lp_chain *chain);
int32_t lp_pet_responder_msg(lp_chain *chain, const lp_secret *k_srv, uint8_t grid, double lat, double lng,
                             uint64_t now_unix_s, lp_buffer *msg_out);   /* then advances the chain */
int32_t lp_pet_initiator_msg(lp_chain *chain, uint8_t grid, double lat, double lng, uint64_t now_unix_s,
                             lp_buffer *msg_out);                        /* one message per counter */
int32_t lp_pet_server_store(const uint8_t *state, size_t state_len, const uint8_t *b_msg, size_t b_len,
                            uint64_t at_unix_s, lp_buffer *state_out);
int32_t lp_pet_server_eval(const lp_secret *k_srv, const uint8_t *state, size_t state_len,
                           const uint8_t *a_msg, size_t a_len, uint64_t at_unix_s, uint32_t max_age_s,
                           lp_buffer *msg_out, lp_buffer *state_out);   /* Expired beyond max_age_s */
int32_t lp_pet_server_revision(const uint8_t *state, size_t state_len, uint64_t *revision_out);
int32_t lp_pet_finish(lp_chain *chain, uint8_t grid, const uint8_t *server_msg, size_t len, bool *equal_out);   /* a result advances the chain */

int32_t lp_release_verify(const uint8_t *checksums, size_t checksums_len,
                          const uint8_t *signature, size_t signature_len,
                          const uint8_t *release_key, size_t key_len);

void    lp_buffer_free(lp_buffer buf);
```

The functions for `limits` follow the same pattern. `lp_limits_check_move` takes a `StickyCell` as bytes, and `lp_limits_check_query` takes no cell.

### Message format v1

All numbers are big-endian. Messages with keys or signatures start with version, suite and type. The only suite is `0x01`: P-384, ML-KEM-1024, ML-DSA-87 and SHA3-256. A curve point is encoded uncompressed and is 97 bytes long. This representation and the order ECDH before ML-KEM match RFC 10024. RFC 9846 and BSI TR-03111 describe the same point representation: one byte with the value 4, followed by X and Y with 48 bytes each. The other sizes come from FIPS 203, Table 3 (ML-KEM-1024) and FIPS 204, Table 2 (ML-DSA-87). A KEM key consists of the curve point (97 B) and the ML-KEM-1024 key (1568 B). A ciphertext consists of the ephemeral curve point (97 B) and the ML-KEM-1024 ciphertext (1568 B). An ECDSA signature consists of r and s with 48 bytes each. This is the plain format from BSI TR-03111, section 5.2.1, which the guideline recommends for all applications. Times are seconds since 1970 as u64.

| Message | Layout | Size |
| --- | --- | --- |
| `IdentityKey` | Version `0x01` · suite · type `0x01` · curve point 97 B · ML-DSA-87 key 2592 B | 2692 B |
| `PublicBundle` | Version `0x01` · suite · type `0x03` · KEM key 1665 B | 1668 B |
| `SignedBundle` | Version `0x01` · suite · type `0x02` · `PublicBundle` 1668 B · valid from u64 · valid until u64 · ECDSA signature 96 B · ML-DSA-87 signature 4627 B | 6410 B |
| `InitMsg` | Version `0x01` · suite · type `0x04` · ephemeral KEM key 1665 B · ciphertext `c_B` 1665 B | 3333 B |
| `RespMsg` | Version `0x01` · suite · type `0x05` · ciphertext `c` 1665 B · ciphertext `c_A` 1665 B · HMAC-SHA-256 32 B | 3365 B |
| `ConfirmMsg` | Version `0x01` · suite · type `0x09` · HMAC-SHA-256 32 B | 35 B |
| `ResponderMsg` | Version `0x01` · type `0x06` · `pair_id` 16 B · direction 1 B · counter u64 · grid 1 B · salt 16 B · value `m_B` 5 B | 49 B |
| `InitiatorMsg` | Version `0x01` · type `0x07` · `pair_id` 16 B · direction 1 B · counter u64 · grid 1 B · value `m_A` 5 B | 33 B |
| `ServerMsg` | Version `0x01` · type `0x08` · `pair_id` 16 B · direction 1 B · counter u64 · grid 1 B · value `m` 5 B | 33 B |
| `ReleaseSignature` | Version `0x01` · suite · type `0x0A` · ECDSA signature 96 B · ML-DSA-87 signature 4627 B | 4726 B |
| `LimitState` | Version `0x01` · type `0x0B` · end of lockout i64 · last position: flag 1 B, then cell and time i64 if the flag is 1 · count u16, then per own cell: cell, time i64 · count u16, then per query: target 16 B, cell, time i64 | variable |
| `SybilState` | Version `0x01` · type `0x0C` · count u16, then per account: account 16 B, time i64 | 4 B + 24 B per account |
| `PetServerState` | Version `0x01` · type `0x0D` · flag 1 B, 1 once the state is bound to a pair · `pair_id` 16 B · direction 1 B · highest counter u64 · revision u64 · count 1 B, then per open `m_B`: counter u64, grid 1 B, time of arrival u64, salt 16 B, value `m_B` 5 B | 37 B + 38 B per open `m_B` |
| `SecretBundle` | Version `0x01` · suite · type `0x0E` · P-384 secret key 48 B · ML-KEM-1024 seed 64 B | 115 B |
| `IdentitySecret` | Version `0x01` · suite · type `0x0F` · P-384 secret key 48 B · ML-DSA-87 seed 32 B | 83 B |
| `ChainKey` | Version `0x02` · type `0x10` · `pair_id` 16 B · direction 1 B · `side_m` u32 · `not_after` u64 · minimum interval u32 · time of the last message per grid 3 × u64 · counter u64 · flag 1 B, 1 once the counter has given its message · chain key 32 B | 100 B |
| `StickyCell` | Version `0x01` · type `0x11` · slot u64 · cell | 11 B + length of the reference |

`ChainKey` is the only format in version 2. Every other format stays in version 1.

The formats from type `0x0B` on never go over the network. The application stores them: `LimitState`, `SybilState`, `StickyCell` and `PetServerState` on the server, `SecretBundle`, `IdentitySecret` and `ChainKey` as secrets on the device. In `LimitState`, `SybilState` and `StickyCell` a cell is one length byte followed by its MGRS reference, and times are seconds since 1970 as i64. The time of arrival in `PetServerState` is a u64.

Both signatures in the `SignedBundle` cover the `PublicBundle` and the two times. The messages of the equality test carry no suite byte. Their values are numbers modulo p and need 33 bits, that is 5 bytes. The receiver rejects values that are not smaller than p.

A new format version gets a new version byte and a new `domain_sep`.

### Error model

| Error | Code | Example |
| --- | --- | --- |
| `InvalidCoordinate` | 1 | Latitude outside ±90°, `NaN`, position outside the UTM range |
| `InvalidConfig` | 2 | Bands not ascending, a threshold of the limits is missing, side length below 1000 m, a chain without minimum interval or with an end more than 30 days ahead |
| `Malformed` | 3 | Message too short, wrong type, value not smaller than p, messages from A and B with different grid numbers or directions |
| `UnsupportedVersion` | 4 | Unknown version byte |
| `InvalidKey` | 5 | ML-KEM key fails the check per FIPS 203 section 7.2, curve point fails the check per SP 800-56A |
| `RandomFailure` | 6 | The operating system delivers no entropy for the random number generator |
| `ConfirmationFailed` | 7 | The key confirmation does not match |
| `StaleCounter` | 8 | Counter not larger than the last one, `m_B` already evaluated, the messages from A and B carry different counters, or a second message from a chain at the same counter |
| `SignatureInvalid` | 9 | One of the two signatures is invalid |
| `UnsupportedSuite` | 10 | Unknown suite byte |
| `Expired` | 11 | The signed key is not yet valid or no longer valid, `m_B` is older than the maximum age, or a chain is used after its end |
| `Internal` | 12 | A defect inside the library. The C ABI returns it when a function panics |
| `TooSoon` | 13 | A chain gives a second message in the same grid within its minimum interval |

In Rust this is an `enum Error`. The bindings map the code to the usual form of the language: `LibProximityException` in .NET, `throws` in Kotlin and Swift, `Error` with `code` in JavaScript.

### Example in C#

```csharp
using LibProximity;

var grid = Grid.Default();   // 10 km squares, Grid.Mgrs(1000) for 1 km
var a = grid.Snap(48.2082, 16.3738);
var b = grid.Snap(48.1920, 16.3150);

var bands = new Bands(10000, 25000, 50000, 100000);   // limits in metres, chosen by the app
var band = bands.Between(a, b);
```

### Packages

| Platform | Package | Tooling |
| --- | --- | --- |
| Rust | Crate `libproximity`, as a `.crate` file on the GitHub release or as a git dependency on the release tag | Cargo |
| .NET and MAUI | NuGet `LibProximity` | `csbindgen`, native libraries under `runtimes/<rid>/native/`, iOS statically through `__Internal` |
| Android | Maven AAR `at.lechner-systems:libproximity` | `uniffi`, `cargo-ndk` |
| iOS and macOS | Swift package with the `.xcframework` in the commit of the release tag, and as a zip file on the GitHub release | `uniffi` |
| Node.js | npm `@lechnersystems/libproximity` | `napi-rs` |
| Browser | npm `@lechnersystems/libproximity-wasm` | `wasm-pack` |

All packages are built in CI from the same commit. The NuGet, Maven and npm packages go to GitHub Packages of the source code repository. GitHub Packages accepts npm packages only with a scope and has no registry for Cargo or Swift, so the crate file and the `.xcframework` are attached to the GitHub release. The GitHub Packages documentation describes no package signatures and no npm provenance. The release signature with ML-DSA-87 and ECDSA P-384 covers the file `SHA384SUMS` on the GitHub release, which lists the checksums of the package files attached there. No package manager checks this signature: a check means comparing the installed package file with `SHA384SUMS` by hand. The Swift package takes the `.xcframework` from the commit of the release tag and not from the release. The signature covers the zip file of that `.xcframework`, so checking the Swift path means comparing the unpacked zip with the files in the tag commit. License: MPL-2.0 (Mozilla Public License, version 2.0). The copyleft applies per file. Someone who distributes the library, changed or not, must make its source files available under the MPL. The rest of an application keeps its own license, open or proprietary.

## Limitations and open questions

- The library has not been audited externally. According to their own documentation, the Rust crates it builds on are not independently audited, and none is a validated cryptographic module.
- The cell itself remains visible. The KU Leuven study considers even a grid of about 111 m insufficient in sparsely populated areas. The application chooses the cell size per region.
- The promise of layer 1 holds for a single query. A cell change reveals that a device crossed a boundary. The margin at a cell change only prevents the flipping. The fixed points in time only hide when within the slot the change happened.
- In layer 3, an authorized peer can test any cell, one guess per message from B, without a spoofed position. The minimum interval and the end of the chain slow that down and limit how long it lasts. They do not prevent it (section Query budget).
- Layer 3 has no margin and no time slots. The chain maps every position directly to its cell, so a peer that tests often sees each cell change in each of the three grids when it happens. The intersection of three cells is smaller than a cell of layer 1: at the smallest side length of 1000 m it is about 0.43 km². An application that wants the protection of the section Cell changes over time in layer 3 must hold back position updates itself.
- Layers 1 and 2 compute on the server with positions in the clear. If an application uses them for the same parties as layer 3, the server knows their positions anyway. That the server learns nothing about the locations holds only if the positions of these parties do not reach it otherwise.
- In the browser the server also delivers the code. A server that sends a changed WebAssembly or JavaScript file reads positions and keys on the device, and nothing inside the library can prevent that. For a web client, the statement that the server learns no locations does not hold against its own server.
- The conversion to MGRS relies on the crate `geoconvert` and through it on GeographicLib. It was not compared with the NGA formulas (NGA.SIG.0012).
- The rule for clipped squares, the margin at a cell change, the encoding of the hexagonal cells, and the offset of the three grids are the project's own definitions.
- The deviations from the paper in layer 3 and the ratchet of the pair key are the project's own definitions. The proof in the paper does not cover them, and a proof of their own is missing.
- The primitives are standardized. What libproximity builds from them is its own design and has no proof: the changes to the equality test, the chain, the exchange made of three KEM steps, and the reduction of the PRF output modulo p. No formal model of the exchange exists, for example in Tamarin or ProVerif.
- No standard exists for the limits of layer 2. The speed rule relies on MaxPace. The other rules are the project's own definitions. The test suite must show their effect. Someone who runs a control account detects the quiet throttling.
- The limits of layer 2 slow an attacker down less than the table suggests. The speed rule compares cell centres, and a point can lie up to 2.5 cell sizes from the centre of its cell. Each step therefore has 5 cell sizes free, however little time has passed. With the default grid that is 50 km. The first position of an account is not checked at all. The rule that counts is the number of own cells per target, and several accounts get around it, because the rule for several accounts only gives a signal. Repeated queries from the same cell are never counted. Someone who only watches over a long time therefore sees every cell change of a target, and with it the cells of home and work and the times in between. A state holds at most 1024 pairs of target and own cell within the query window. An account beyond that gets `deny` for every new pair until old entries expire.
- The speed rule measures the average speed since the last accepted position. A real journey faster than the threshold stays rejected after the lockout until enough time has passed for the distance: from Vienna to New York at 70 m/s that is about 27 hours. An application that raises the threshold to the speed of an aircraft loses the rule against probing nearby cells.
- A chain gives one message per counter only within one copy of the chain. The library cannot see a backup or a second device. The application must make sure that such a copy is not continued. Stored as described in section Ratcheting the pair key, a chain has no backup and no copy. The salt of each `m_B` protects B if a copy gives one second message at a counter. It does not protect B from the third message on, and it does not protect A.
- The chains protect only past runs. One chain key is enough to compute every later one. Someone who reads an exported `ChainKey` and records the server's messages can evaluate all later runs of that direction for as long as the chain is in use, at most 30 days. A stolen chain key ignores the end of the chain. Only the honest side stopping and a new key exchange end it.
- A short comparison code for identity keys is not offered. Without an extra commitment round like ZRTP, an attacker in the middle can make two short codes match.
- The messages of the equality test are not authenticated by the library. Without the binding of `pair_id` and role to an account, someone who knows a `pair_id` can use up messages or block a direction.
- The server sees the metadata of the equality test: the `pair_id`, direction, counter, grid number and salt of every message, and when and how often a pair tests. With the binding to accounts it knows which accounts are paired. The locations and the result stay hidden from it.
- No standard is known for the private proximity test. Layer 3 relies on a peer-reviewed paper from 2011. The protocol does not protect when the server colludes with one side.
- A server that colludes with one side includes the operator itself. An operator that controls an account paired with a user holds both roles and learns that user's cell in every run. The library cannot tell such an account from any other.
- The equality test assumes a server that follows the protocol. A server that adds a value d to `m_A` before it answers makes A test the cell `a + d`: A reads a match exactly when `b = a + d`. A cannot detect the change. A server that also learns the result can test where B is relative to A, one guess per run. The protocol of the paper has no protection against this, and none is added here.
- That the server does not learn the result holds for the messages of the test only. If the application acts differently after a match, for example stops after the first grid that matches, the server reads the result from that. The application must run all three grids every time and behave the same toward the server whatever the result.
- The server key `k_B` is not ratcheted. Someone who captures it later can compute r for old runs. The locations then remain masked by k1 and k2.
- SP 800-227 lists the authenticated exchange as an example, not as an approved protocol of its own. The format of the confirmation data is described there for one KEM step. Applying it to three steps is the project's own adaptation.
- The signatures bind the KEM keys to an identity key. The application must establish who an identity key belongs to. If it does not, an active server can swap identity keys and read along. The application also handles revocation before expiry.
- The application provides the channel to the server. The hybrid TLS group cannot be enforced everywhere. The BSI has announced it, but has not yet recommended it in TR-02102-2, version 2026-01.
- The BSI lists Brainpool curves in TR-02102-1. This design uses only P-384.
- NIST SP 800-224, the successor to FIPS 198-1, is still a draft. libproximity relies on FIPS 198-1.
- A formal approval requires a generator that is validated against the SP 800-90 series and FIPS 140. A documented indication of that exists only for Windows. The library cannot detect a restored VM snapshot. Protection there depends on fresh entropy from the operating system.
- Security category 5 protects the recorded key exchange. It does not help against guessing by an authorized peer, because only a few hundred cells are plausible in a city.
- ML-KEM-1024 and ML-DSA-87 make the messages larger. A signed static key has 6410 bytes.
- The application sets the band limits, the limit thresholds, margin and interval at a cell change, and the query budget. The library prescribes no values for them. Only the cell size has a default.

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
- [NIST SP 800-90C: Recommendation for Random Bit Generator (RBG) Constructions](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90C.pdf), September 2025
- [NIST IR 8547: Transition to Post-Quantum Cryptography Standards](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf), October 2026
- [BSI TR-02102-1: Cryptographic Mechanisms, Recommendations and Key Lengths](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf?__blob=publicationFile), version 2026-01
- [BSI TR-02102-2: Use of Transport Layer Security (TLS)](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-2.pdf?__blob=publicationFile), version 2026-01
- [BSI TR-03111: Elliptic Curve Cryptography](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03111/BSI-TR-03111_V-2-1_pdf.pdf?__blob=publicationFile), version 2.10
- [RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/), Proposed Standard, August 2026
- [RFC 9846: The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc9846.txt), Standards Track, July 2026
- [RFC 5639: ECC Brainpool Standard Curves and Curve Generation](https://www.rfc-editor.org/rfc/rfc5639.txt), Informational, March 2010
- [NGA.STND.0037, version 2.0.0: Universal Grids and Grid Reference Systems](https://legallandconverter.com/files/NGA.STND.0037_2.0.0_GRIDS.pdf), National Geospatial-Intelligence Agency, 28 February 2014
- [FGDC-STD-011-2001: United States National Grid](https://www.fgdc.gov/standards/projects/usng/fgdc_std_011_2001_usng.pdf), Federal Geographic Data Committee
- [IOGP Publication 373-7-2: Geomatics Guidance Note 7, part 2](https://www.iogp.org/wp-content/uploads/2019/09/373-07-02.pdf), September 2019
- [W3C Web Cryptography Level 2](https://www.w3.org/TR/WebCryptoAPI/), First Public Working Draft, 22 April 2025
- [KEM Combiners](https://eprint.iacr.org/2018/024), Giacon, Heuer and Poettering, PKC 2018, cited by NIST SP 800-227 for the key combiner
- [The PQXDH Key Agreement Protocol](https://signal.org/docs/specifications/pqxdh/), Signal, revision 3
- [Swipe Left for Identity Theft: An Analysis of User Data Privacy Risks on Location-based Dating Apps](https://people.cs.kuleuven.be/~stijn.volckaert/papers/2024_USENIX_Dating.pdf), Dhondt et al., USENIX Security 2024
- [Location Privacy via Private Proximity Testing](https://crypto.stanford.edu/~dabo/pubs/papers/locpriv.pdf), Narayanan et al., NDSS 2011
- [MaxPace: Speed-Constrained Location Queries](https://www.cse.chalmers.se/~andrei/cns16.pdf), Hallgren, Ochoa and Sabelfeld, IEEE CNS 2016
- Operating system random number generators: [Microsoft BCryptGenRandom](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgenrandom), [Microsoft FIPS 140 for Windows 11](https://learn.microsoft.com/en-us/windows/security/security-foundations/certification/validations/fips-140-windows11), [Apple Platform Security](https://support.apple.com/guide/security/random-number-generation-seca0c73a75b/web), [Apple certifications](https://support.apple.com/guide/certifications/apple-cryptographic-module-validation-apc30d0ed034/web), [Linux getrandom(2)](https://man7.org/linux/man-pages/man2/getrandom.2.html)
- Package registries: [NuGet Signed packages reference](https://learn.microsoft.com/en-us/nuget/reference/signed-packages-reference), [npm Generating provenance statements](https://docs.npmjs.com/generating-provenance-statements), [Maven Central Requirements](https://central.sonatype.org/publish/requirements/)
- Documentation of the Rust crates on docs.rs: [ml-kem](https://docs.rs/ml-kem/latest/ml_kem/), [p384](https://docs.rs/p384/latest/p384/), [bp384](https://docs.rs/bp384/latest/bp384/), [ml-dsa](https://docs.rs/ml-dsa/latest/ml_dsa/), [hmac-drbg](https://docs.rs/hmac-drbg/latest/hmac_drbg/), [geoconvert](https://docs.rs/geoconvert/latest/geoconvert/), [zeroize](https://docs.rs/zeroize/latest/zeroize/), [getrandom](https://docs.rs/getrandom/latest/getrandom/)
