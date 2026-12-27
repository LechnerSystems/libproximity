# libproximity: Technical Whitepaper

10 December 2026

libproximity is an open-source library in Rust that protects location and proximity features against tracking. It combines a fixed grid with coarse distance bands, limits against spoofed positions, and a private proximity test that hides positions from the server only while all of these hold at once: both sides checked each other's identity key, both use a native application whose publisher is not the operator of the server, no account paired with the user belongs to the operator, and the application does not react to a match in a way the server sees (section Guarantees at a glance). In a typical consumer application the operator also publishes the application, and the test then gives no protection against the operator. Towards a paired peer, that test is in practice a lasting shared coarse position: a peer that chooses what it sends finds the other side's hexagon within a few runs and follows every change of it for as long as the pair runs (section Query budget). Pairing means sharing that cell. The grid, the bands and the limits compute on the server with positions in the clear. Only the proximity test hides the location from the server. It compares the hexagonal cell of one party with the cells near the other party, and canary entries let the asking party detect, with a probability that the section Guarantees at a glance states, a server that changes the test. The key exchange for that test combines ML-KEM-1024 (FIPS 203) with ECDH on the curve P-384, following NIST SP 800-227. The keys are signed with ML-DSA-87 (FIPS 204) and ECDSA P-384 (FIPS 186-5). An attack test suite checks any location API against known attacks.

## Guarantees at a glance

Each statement in this paper that holds only under a condition points back to this table. The sections named in the last column explain the details.

| Attacker | Protected | Protected only if | Not protected |
| --- | --- | --- | --- |
| Other users, through layers 1 and 2 | The position within the cell. Spoofed positions and query series gain little within the limits | The application uses `snap_sticky` with every position and sets the limits | The cell the application reveals, and every change of it. Over weeks this shows home and work (Limitations) |
| Several fake accounts | The same as above for each account | The application acts on the Sybil signal | Accounts that spread their queries get more answers. The signal blocks nothing |
| Paired peer, through layer 3 | The position finer than the cell of layer 3, a hexagon of side s. B's cell changes at most once per `slot_s` | `min_interval_s`, which is also the schedule of the client, sets how fast it learns. It tests K cells per run. The budget holds per pair: the application keeps one pair per peer and passes the old responding chain as `previous` at every renewal, which uses it up | That hexagon, after a few runs or, with a modified application within ρ of B, after one run, and every later change of it (Query budget) |
| Server operator, honest but curious | The positions in the equality test, but only for pairs that checked each other's identity key. Without that check the server that delivers the keys can swap them and read every cell, so `pet::chains` refuses an unverified pair unless `allow_unverified` is set | Both sides checked each other's identity key, both use a native app, the operator controls no account paired with the user, and the application does not react to a match in a way the server sees | Which pairs test and when, when a device is online, the positions of layers 1 and 2, every web client (Limitations), and the IP address of every upload, about 288 a day at a 300 s interval, which often gives the city or the network and over time home and work. A relay or Oblivious HTTP (RFC 9458) between device and server hides it |
| Server operator that changes messages | Detection, not prevention: A detects each shifted entry of a batch with probability C/n and a shift of every entry always. With C = K, a single shifted entry goes unnoticed in half of the runs | Always: every pair has at least one canary | A shifted entry that is not a canary goes unnoticed and makes A test another cell. A detected change names no culprit, because a cheating B looks the same, and it ends the pair (Limitations) |
| Another account, through registrations and claims | The identity of every account: an account sends registrations and claims only in the name of the identity key its exchange of purpose `Server` authenticated (`ServerKey::peer`) | The server adds each account with the `ServerKey` of that exchange and never with an identity key the account names | Nothing beyond the conditions |
| Server and peer together | Nothing in the equality test | Not applicable | Everything the peer learns, combined with everything the server sees |
| Active attacker in the network, also with a quantum computer | The keys of the exchange | Each side checked whom the identity key belongs to, by QR code or by typed digits (Checking identity keys) | A key that was swapped before anyone checked it |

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

Goal: A single query of layers 1 and 2 locates a device no more precisely than the cell the app deliberately reveals. The cell size is an app setting and can be set larger per region or device. Three things lie outside this goal. A cell change shows that a device is at a cell boundary (section Cell changes over time). An authorized peer in layer 3 narrows the location down to one hexagon of side s, about 4.6 km² at the smallest usable side length of about 1326 m (section Query budget). Someone who watches the cells of a device for weeks sees where it stays at night and during the day.

| Attacker | Capabilities | Protection by libproximity |
| --- | --- | --- |
| Foreign client | Any spoofed positions, many queries, scripts | Grid, distance bands, limits (layers 1 and 2) |
| Several fake accounts (Sybil) | Spreads queries across accounts | Limits per device and target, only partly (see Limitations and Guarantees at a glance) |
| Authorized peer | Knows the shared key, chooses the value it sends freely | Each run tells it whether B's cell is one of the K cells it sent, and a modified application also which one. It needs no spoofed position to test any cells it likes, K guesses per batch from B. A malicious peer finds the cell of B within a few runs, depending on the upload rate and what it already knows (section Query budget). Pairing is trust |
| Server operator, honest but curious | Sees all messages to the server | See Guarantees at a glance. Only if both sides have checked the identity key of the other (section Checking identity keys) and use a native app whose code the operator cannot change, and no account paired with the user belongs to the operator. Then it learns nothing about the locations in the equality test as long as it colludes with neither side. It learns the result only if the application acts differently after a match (see Limitations). It sees which pairs test and when |
| Server and peer together | Share their knowledge | Not covered |
| Active attacker in the network, also with a quantum computer | Swaps public keys or impersonates the peer | Static keys are signed with ECDSA P-384 and ML-DSA-87. Both sides prove possession of their key. This protects only if each side has checked whom the identity key of the other belongs to, for example by comparing its fingerprint over another channel. Without that check, a server that delivers the keys can swap them and read along (see What the signature does not provide) |
| Record now, decrypt later | Stores the key exchange and attacks it with a future quantum computer | Key exchange with ML-KEM-1024, combined with ECDH on P-384 |

**What libproximity does not protect.** A peer that a user pairs with can find out the cell of that user, because it can test any cell it likes. Someone who sees the cell of a device over time, through layer 1 or through layer 3, learns where it stays at night and during the day. Both follow from what a proximity feature does and cannot be removed by cryptography. The library limits the rate and the duration (sections Query budget and Ratcheting the pair key). The application decides who may see whom. Showing a distance only to people who both agreed to it is the most effective protection.

Out of scope: a compromised device, locating through IP address, cell towers or photos, and metadata such as online times. Apps must protect these channels separately. Layer 3 makes one of them sharper: every device connects to the server once per `min_interval_s`, so the server sees its IP address at that rate (Guarantees at a glance).

## Architecture

The core is a Rust crate with no network or database access. It only computes: the app calls it on the server or the device and stores data itself. This keeps the library small, easy to audit, and independent of the backend.

| Module | Runs on | Task |
| --- | --- | --- |
| `grid` | Server, client | Map a position to a fixed cell, return the cell centre |
| `bands` | Server | Convert the distance between two cell centres into a coarse band |
| `limits` | Server | Detect implausible movements and query series, return a decision |
| `pairing` | Client, server | Signatures, authenticated hybrid key exchange, and private equality test after Narayanan et al. |
| `harness` | Development, CI | Run attack scenarios against any location API, behind the Cargo feature `harness` |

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

The application sets the band limits B. The library ships no default values. The lowest limit must not be smaller than the cell size. A limit should lie at least 1 % away from every multiple of the cell size. The distance is measured between cell centres on a sphere of radius R, while the grid is laid out in UTM metres, so the distance of two cells that touch is not exactly the cell size and differs with direction and latitude. At a limit equal to the cell size, the direct neighbours of a cell can therefore fall into band 0 or band 1 depending on the direction. With 10 km cells and a limit of 10,000 m, the cell 33UXP04 (Vienna) has its east neighbour at 9,984 m in band 0 and its north neighbour at 10,014 m in band 1.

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

`Grid::snap_sticky` returns a `StickyCell`: the cell together with the slot it was decided in and the slot length (`StickyCell::interval_s`). A cell holds until the end of the slot in which it was decided, measured in the interval stored with it: `(prev.slot + 1) * prev.interval_s`. A changed `interval_s` applies from the next decision on. A stored slot whose end overflows is `Malformed`. The first position of an account has no previous cell and gives its own cell. Layer 2 accepts only a `StickyCell` as a new position, and a query counts from the cell that layer 2 accepted last. The cell an account shows therefore changes at most once per slot, however often and from however many accounts it is queried, as long as the application passes the stored `StickyCell` back as the previous cell. Layer 2 cannot check that: a call without a previous cell gives a new cell at once. This bounds watching but does not prevent it. In the C ABI and the bindings a `StickyCell` is a stored state, and a bare cell reference is refused. The application can still build such a state itself, so the type keeps an application on the intended path and is no protection against the application.

## Layer 2: Limits against spoofed positions and query series

Grid and bands limit what a single query reveals. The limits restrict how many queries an attacker can combine. The `limits` module stores nothing itself: the app passes in the previous state and gets back a decision (`allow`, `degrade`, `deny`) and the new state.

| Rule | Detects | Default reaction |
| --- | --- | --- |
| Speed from the last position, or from any stored own cell of the last hour, above a threshold | Jumps caused by GPS spoofing | The new position is ignored for a lockout period |
| Too many different own cells per hour | Probing of cell boundaries | Bands become coarser for this account |
| Too many queries on the same target from different cells | Targeted trilateration | The target appears without a distance for this account |
| Many accounts on one device or network query the same target | Sybil attacks | Signal to the app, no automatic block |
| Optional: the first accepted position of an account is younger than `cold_start_s` | Accounts created for one attack | Bands become coarser for this account. Honest new users get the same, and an attacker who creates accounts early is not slowed down |

The reaction is quiet and comes without an error message. Someone who runs a control account of their own still detects the throttling. The library ships the rules without default values. The application must set every threshold, otherwise the library rejects the configuration. No standard exists for these rules. The speed rule follows the peer-reviewed approach MaxPace by Hallgren, Ochoa and Sabelfeld (IEEE CNS 2016), which limits proximity queries by the speed of the requester. The test suite shows whether the chosen values stop the attacks from the study. A count threshold above 65534 (`max_cells_per_hour`, `max_query_cells_per_target`, `max_accounts_per_origin`) is `InvalidConfig`: the state keeps up to two entries more than the threshold, the oldest as the anchor of the speed rule, and counts its entries in u16 fields. Parallel requests of one account start from the same `LimitState`, `SybilState` and `StickyCell`, and the later write overwrites the earlier one, so a recorded query or move is lost. The application reads, checks and writes each state in one transaction or with a conditional write on a row version, and on a conflict runs the call again with the newly read state.

## Layer 3: Private proximity test between two parties

Two parties who share their location with each other learn in each run only whether they are close to each other. Over several runs, a peer that chooses what it sends learns the other's cell, a hexagon of side s (section Query budget): pairing means revealing that cell to the peer. No standard is known for this task. Layer 3 therefore adopts a published, peer-reviewed protocol: the asynchronous private equality test with a server (protocol 2) by Narayanan, Thiagarajan, Lakhani, Hamburg and Boneh (NDSS 2011).

The paper reduces the proximity test to an equality test. It covers the plane with hexagonal grids and runs one test per grid. libproximity uses one grid and tests B's cell against a candidate set of A: every cell that contains a point near A. One run tests the whole set at once, in a batch of independent instances of the paper's protocol (section One run: a batch). Section History describes version 1 of layer 3.

Because the earth is not a plane, the paper divides it into strips of 1 degree of latitude each and lays out the grid flat within each strip. At the strip boundaries the cells do not line up. According to the paper, there is a small error probability there. The grid size is configurable. The paper names 10 m, 100 m and 1000 m as presets. libproximity allows side lengths from 1000 m to 20 km.

### Cells

The paper does not define how a cell becomes a number. libproximity defines it itself:

1. **Strip:** t is the latitude in degrees, rounded down, plus 90. Layer 3 applies in the same range as layer 1, from 80 degrees south to below 84 degrees north. t is therefore between 10 and 173.
2. **Plane:** Within the strip, `x = R · cos(φ_m) · λ` and `y = R · (φ - φ_s)`, with angles in radians. φ\_s is the southern edge and φ\_m the middle of the strip, and λ lies between -π and π. R is 6,378,137 m, the semi-major axis of WGS 84.
3. **Grid:** The hexagons have a side length s from 1000 m to 20,000 m and are pointy-topped. The centres are at `(√3 · s · (q + r/2), 1.5 · s · r)` for integers q and r.
4. **Cell:** A point belongs to the hexagon with the nearest centre. On a tie, the smaller r wins, then the smaller q. A hexagon that an edge of the strip cuts is not a cell of its own, because the piece inside the strip would be smaller than a hexagon. The hexagons of row r reach from s below their centres to s above them. A row is complete if the southern and the northern edge of the strip cut none of its hexagons. A point whose hexagon lies in another row counts toward the nearest complete row, and there toward the hexagon whose centre is nearest in the east-west direction. On a tie, the smaller q wins. If no row is complete, the lowest row counts that the southern edge does not cut. In the same way, a hexagon that the 180th meridian cuts counts toward the nearest hexagon of its row that lies entirely within the strip.
5. **Number:** `n = t · 2^24 + (r + 2) · 2^16 + (q + 32768)`. For s from 1000 m upward, `r + 2 < 256` and `q + 32768 < 65536` hold. So n is smaller than 180 · 2^24 and fits in 32 bits.

A merged cell is larger than a hexagon. At the southern or northern edge of a strip it is up to `3.5 · s` high, where a hexagon is `2 · s` high. At the 180th meridian it is up to twice as wide. Two parties there count as close at somewhat larger distances. Merging the cut hexagons is the project's own definition. On the ground, the east-west scale of the plane deviates from the true scale away from the middle of a strip, by up to 8 percent at 84 degrees north.

### Candidate set

The settings of a pair fix a detection radius d of at least 1000 m and the margin of the sticky rule (section Sticky cells in layer 3). With ρ = d + margin, the candidate set of A holds every cell that contains a point whose ground distance to A's position is at most ρ. The set may hold more cells, which only adds false matches. It never holds fewer.

The plane of a strip distorts distances. Its east-west scale uses `cos(φ_m)`, while the ground scale at latitude φ is `cos(φ)`. A ground distance g is therefore at most `σ · g` in the plane, with `σ = max(1, cos(φ_m) / cos(φ))`. A computes the set in five steps:

1. **Strips:** every strip from the one that holds the latitude `φ - δ` to the one that holds `φ + δ`, where δ is ρ as an angle on the sphere of radius R. Both latitudes are moved outward by 1 mm against rounding. Strips outside the range of layer 3 contribute nothing.
2. **Projection:** A's position is projected into the plane of each of these strips with the formulas of step 2 of the cell definition, also when it lies outside that strip. For the 180th meridian it is projected a second and a third time, shifted by the full east-west width of the plane to either side.
3. **Hexagons:** in each projection, A takes every hexagon whose part inside the strip and inside the 180th meridian lies within `σ · ρ` of the projected point, plus 1 mm against rounding. σ uses the most poleward latitude of the disk, `|φ| + δ`, capped at 89 degrees.
4. **Merging:** each hexagon maps to the cells its points belong to under step 4 of the cell definition. A hexagon of a complete row maps to itself. A hexagon that the 180th meridian cuts maps to the nearest hexagon of its row inside the meridian. A hexagon of a row that the strip edge cuts maps to an interval of the nearest complete row: every hexagon whose centre is nearest in the east-west direction to a point of the cut part within the east-west extent of the disk.
5. **Set:** the union over all strips and projections, sorted ascending, without duplicates.

If B is within d of A, B's cell is in the set. This also holds for a cell that B keeps under the sticky rule, because that cell has a point within the margin of B's position. A test in CI asserts this for 200,000 pairs of points, and a longer test that runs on request for 2,000,000. The points lie near the strip edges at 48 degrees north, 80 degrees south, the equator and just below 84 degrees north, anywhere in the strips from 82 to 84 degrees north, and near the 180th meridian, for side lengths from 1000 m to 20 km.

Every batch of a pair has the same number of entries, so K, the largest size of the set, is fixed per pair. The library computes an upper bound σ\_max of σ over every strip and position for the given ρ. It is about 1.08 for small ρ and below 1.13 for every allowed ρ. K follows from the ratio `ρ · σ_max / s`:

| `ρ · σ_max / s` | K |
| --- | --- |
| at most 0.45 | 4 |
| at most 0.9 | 7 |
| above 0.9 | `InvalidConfig` |

Because d is at least 1000 m and the margin at least 100 m, the smallest side length a pair can use is about 1326 m. A search fixed the two values of K. It covers positions near the strip edges at 80, 79, 60 and 30 degrees south, the equator, 30, 48, 60, 70, 80 and 83 degrees north and just below 84 degrees north, the merged cells and the 180th meridian, for 16 side lengths from 1000 m to 20 km. It samples 40 points per side length and enlarges the radius by one sample step, so its result bounds every position between the points. It found at most 4 and 7. It covers the sampled side lengths, not every side length. CI runs a smaller version with 4 side lengths and 12 points per side length. A set larger than K gives a batch of padding only, as without a position, so the slot looks like every other one to the server; `Client::tick` reports it in `Outgoing::candidates_dropped` (section Limitations and open questions). The candidate set, the ratios and the values of K are the project's own definitions.

### One run: a batch

A run is one batch of n = K + C entries at one counter. Each entry i, counted from 0, is an independent instance of protocol 2 of the paper with masks of its own. C is the number of canary entries, from K to 16, and n is at most 32. A server that changes every entry that is not a canary stays unnoticed with probability 1 / binom(K + C, K): with C = 1 that is one run in five for K = 4 and one in eight for K = 7, enough to hide a match. With C = K it is 1/70 and 1/3432. Fewer canaries than K therefore give `InvalidConfig`. Three kinds of values fill the entries that hold no cell:

| Name | Value | Use |
| --- | --- | --- |
| Padding | random from [180 · 2^24, 180 · 2^24 + 2^29), fresh per entry | A's value in entries without a candidate |
| `CANARY` | 2^32 + 2 | The value of A and B in canary entries |
| No position | random from [180 · 2^24 + 2^29, 180 · 2^24 + 2^30), fresh per entry | B's value in every other entry when B has no position |

Every cell number is smaller than 180 · 2^24, so neither range and not `CANARY` equals a cell. All values are smaller than p. The two ranges do not overlap, so a batch of B without a position never matches A's padding. The random values come from the generator of the operating system (section Random numbers). A peer that sends a guess instead of a cell hits one of them with probability 2^-29 per entry. With fixed values, a malicious B could send A's padding and make A read a match whenever A has fewer than K candidates, even without a position, and a malicious A could test whether B has no position.

**Canary positions.** For each entry, both sides compute `h_i = HMAC(c_n, "libproximity/v5/canary" ‖ pair_id ‖ direction ‖ counter ‖ i)`, with the counter as u64 and i as one byte. They sort the entries by `h_i` as a big-endian number, ties by i. The first C entries of this order are the canaries of the run. The library computes the order without a branch on it. The server does not know `c_n`, so it cannot tell canaries from other entries.

**Values.** B puts `CANARY` into the canary entries and its cell b into all others, or a fresh value without a position into each of them. A puts `CANARY` into the canary entries and fills the others in ascending order of the index with its candidates in ascending order, then with fresh padding.

**Result.** A computes `z_i = m_i + k2_i` for every entry, without an early exit and without a branch on a result. If `z_i = 0` holds in every canary entry, `finish` returns whether `z_i = 0` holds in any other entry. The API never tells which entry matched. That holds for the library only: A knows `k2_i`, so a modified application computes each `z_i` itself and sees which entry matched. `finish` takes an answer only at a counter at which the chain sent a batch and returns `StaleCounter` otherwise, so an answer without a question cannot end the chain. If a canary entry is not 0, `finish` fails with `RunTampered`, erases the chain key and marks the chain, so every later call on that chain fails with `RunTampered`. The parties then need a new key exchange.

```mermaid
sequenceDiagram
    participant A as Party A (asks), knows the chain key c_n
    participant S as Server, knows B's day key, not c_n
    participant B as Party B, knows c_n and its day key
    Note over A,B: per entry i: k1_i, k2_i = F(c_n, …, i) · r_i = F(k_r of B's day, …, i, salt) · all values modulo p
    B->>S: 1. ResponderBatch: m_B,i = r_i·(v_i + k1_i) + k2_i for every i, counter, salt, day, tag
    S->>A: 2. counters of B's open batches
    A->>S: 3. InitiatorBatch: m_A,i = a_i + k1_i for every i, counter, day, tag
    S->>A: 4. ServerBatch: m_i = r_i·m_A,i - m_B,i, then the server deletes B's batch
    Note over A: 5. z_i = m_i + k2_i. All canaries 0? Then any other z_i = 0 means close
    Note over B: B receives no message
```

*Private equality test after Narayanan et al. in batches, 5 steps. The server only computes with masked values.*

Prerequisites:

- **Keys:** A and B share the pair key `k_AB` (section Post-quantum security). The key exchange also returns the `pair_id`, the identifier of the pair. `k_AB` starts one key chain per direction, see Ratcheting the pair key. `c_n` is the chain key for counter value n. Each client also shares a key `k_C` with the server. It is created by the same authenticated exchange that two parties run with each other, with the purpose `Server`, and the client and the server ratchet it once per UTC day (section Server keys). The r of B's batch comes from B's day key, which only B and the server know.
- **Number space:** Locations are 32-bit numbers, and p is the prime 2^32 + 15, that is 4,294,967,311. Both come from the paper. Each side rejects received values that are not smaller than p.
- **PRF:** F is HMAC-SHA-256 per FIPS 198-1. For the masks of entry i, the key is `c_n` and the input consists of the string `libproximity/v5/pet`, the `pair_id` (16 bytes), the direction (1 byte), the counter as a 64-bit number and i (1 byte). For `r_i`, the key is `k_r` of B's day (section Server keys) and the salt of the batch (16 bytes) follows at the end of the same input. NIST SP 800-108 lists HMAC as a PRF. The paper itself uses AES as the PRF and only the counter as input.
- **Direction:** The byte is `0x00` when the responding side is the one that started the key exchange, otherwise `0x01`. Each direction has its own key chain and its own counter.
- **Salt:** B draws 16 random bytes for every batch and sends them with it. The server keeps the salt with the batch and uses it for r. The salt is not secret, and A does not need it.
- **Counter:** Each run consumes its own counter value. A device creates one batch per counter value, and the library refuses a second one. The server remembers the highest counter per pair and direction and rejects every value that is not larger.
- **Numbers from F:** The 32 bytes of F are split into two 128-bit numbers X1 and X2. `k1_i = X1 mod p` and `k2_i = X2 mod p`. For r, `r_i = (X1 mod (p - 1)) + 1`, with X1 taken from the output for `r_i`. This is how FIPS 186-5, Appendix A.4.1 prescribes it for values from 1 to n - 1. The 128 bits exceed the length of p by more than 64 bits, as the appendix requires. So r is never 0.

Flow, numbered as in the figure:

1. B's chain stands at `c_n`. B draws a salt, computes `(k1_i, k2_i)` from `c_n` and `r_i` from its day key for every entry, and creates `m_B,i = r_i·(v_i + k1_i) + k2_i`. B then advances the chain to `c_{n+1}` and deletes `c_n`. B sends the `ResponderBatch` with direction, counter, the day of its key, the salt and a tag to the server. The server checks the tag with the day key of the account that holds B's role, and rejects the batch if the counter is not larger than the last one.
2. A learns the counter of an open batch of B, from the server or from the schedule of the client (section The client), and aborts if A has already used it.
3. A advances its chain to `c_n`, computes its candidate set and `k1_i`, and sends `m_A,i = a_i + k1_i` in an `InitiatorBatch` with the day of its key and a tag.
4. The server checks A's tag, finds B's batch with the same counter and the same number of entries, answers with `m_i = r_i·m_A,i - m_B,i` using the `r_i` it computed and stored when B's batch arrived, and deletes B's batch in the same step. For each batch from B there is exactly one answer. The server answers only while B's batch is younger than the maximum age (section Server state).
5. A computes `z_i = m_i + k2_i`, checks the canaries and reads the result. A then advances the chain to `c_{n+1}` and deletes `c_n`.

Through `finish`, A learns one bit per run: whether B's cell is one of A's candidates. A match means that B was at most `d + 2 · margin + k · s` away from A when B made its batch, with k about 2 inside a strip of latitude (2.7 for cells of 20 km, which always reach a strip edge), up to about 3.2 near the edge of a strip, where the grid merges cells, and up to about 4.3 near the 180th meridian. The test `a_match_stays_within_the_stated_reach` in `pairing/pet/cells.rs` asserts k ≤ 5 at sampled positions, so the bound is measured, not proven. No match means that B was more than d away from A's position when B made its batch, or that B had no position in the range of layer 3. B can have moved since (section The client). A malicious A, a modified application, learns which of the K values it sent is B's cell, if any. Within ρ of B, it therefore learns B's hexagon in one run, not only that B is close. It may also send other values than its candidates. The canary entries tell it nothing, because B sends `CANARY` there. A malicious B can make A read a match by sending a cell it guesses among A's candidates instead of its own. It cannot hit A's padding except by chance (2^-29 per entry).

The paper shows the following properties for one instance of this protocol:

- It is secure as long as no two of the three parties collude. If the server colludes with one side, both learn the location of the other side.
- The server learns nothing about the locations, not even the result. The values `m_A` and `m_B` that it sees can be simulated with two random values. In a batch every entry has masks of its own, so this holds for each entry.
- B learns nothing. Only A receives the result. For both directions the protocol runs twice.
- Each batch from B is valid for exactly one run.
- Someone who lies about their own location can try guesses. For this, the paper refers to the limited query rate. A batch gives A K guesses per run.
- If a party crosses a cell boundary, a nearby peer can observe that and infer closeness to the boundary. According to the paper, this cannot be eliminated.

The protocol needs no public-key cryptography. It needs only the PRF and arithmetic modulo p. According to the paper, the connection between client and server must use authenticated encryption. That is a duty of the application, because the library has no network code. TLS 1.3 per RFC 9846 with the hybrid group SecP384r1MLKEM1024 per RFC 10024 is recommended, although the IANA registry of TLS supported groups lists the group with "Recommended: N" (status of 2026-11-05). The group cannot be enforced everywhere. In the browser, the application does not choose it. The hexagonal grid of layer 3 is independent of the MGRS grid of layer 1.

### Sticky cells in layer 3

B's chain stores the last cell B sent and the slot of the last decision about it. A slot has the length `slot_s`, a setting of the pair, and its number is B's Unix time divided by `slot_s`, rounded down. `responder_batch` keeps the stored cell for the rest of its slot, whatever the position. In a later slot it keeps the cell as long as a point within the margin of the position lies in it, and otherwise switches to the cell of the position. This is the rule of `Grid::snap_sticky` in layer 1. The margin test checks 128 points on the circle of radius margin around the position. A sample can only miss the old cell, and then B switches to the cell of its position, so detection still holds. A batch without a position leaves the stored cell as it is. After a new key exchange, `pet::chains` takes the previous responding chain (`previous`) and keeps its cell, its slot and the time of its last batch. Otherwise the first batch of the new chain would show the cell without the margin and without the minimum interval, and a peer that forces new key exchanges, for example with a wrong canary value, would see B's cell flip at a boundary each time and get an extra batch. `pet::chains` refuses a previous chain with another `side_m` or `slot_s` with `InvalidConfig`, because its cell would be dropped: a renewal keeps those two settings, and a peer that could change them cannot reset the hysteresis with every renewal. It also refuses a new key whose peer was not verified when the previous chain was verified, with `InvalidConfig` and whatever `allow_unverified` says: a server that swaps the key at a renewal could otherwise turn a verified pair into one it reads. The application passes `previous` at every renewal; without it, the first batch shows the cell without the margin and without the minimum interval. A time or slot after `now_unix_s`, from a clock that jumped ahead, is cut back to it, so a new key exchange heals such a jump. A previous chain that is not a responding chain, or that never sent a batch, gives `InvalidConfig`. A previous chain after its end, used up by an earlier renewal or ended on its own, gives `Expired`: a second schedule from it would go on with its old cell and time next to the new one. The devices therefore run the new key exchange before the chains end. The application should not start a new key exchange automatically after `RunTampered`, and should space such exchanges out.

B's cell therefore changes at most once per `slot_s`, and someone who sees it learns only that B crossed a boundary at some point during a slot. A's candidate set includes the margin, so A finds a peer within d while B keeps its previous cell in a later slot. Because `min_interval_s` is a whole multiple of `slot_s`, every batch of B starts a new slot, so B never sends a cell it has left by more than the margin. With the client, A's result refers to B's batch of the previous slot of the schedule (section The client), so it describes where B was up to two `min_interval_s` earlier, about one when both devices tick at the same offset into their slots.

The stored cell is location data. The chain is stored like a key, on the device only and excluded from backups. The sticky rule in layer 3 is the project's own definition.

### Positions outside the range

Layer 3 covers the same range as layer 1, from 80 degrees south to below 84 degrees north. A valid position outside it counts as no position: B sends the values for no position (table in section One run) and A a batch of padding only. Such a batch looks like every other one, so the server cannot see that the device is in a polar region. The peer cannot test for it either, because the values without a position are random: it reads no match, as for a peer that is far away. An invalid position, such as `NaN`, stays an error.

### History

Version 1 of layer 3 used three hexagonal grids with the same numbering, the second shifted by `(0, s)` and the third by `(0, -s)`, and ran one equality test per grid. Two parties counted as close if they shared a cell in at least one of the three grids, which holds in the plane of a strip for points closer than `√3/2 · s`. Two properties led to the change. A peer that tests often ends at the intersection of three cells, one sixth of a hexagon, about 0.43 km² at s = 1000 m. And the guarantee did not hold across strip boundaries and the 180th meridian: two parties a few metres apart on either side could share no cell in any of the three grids. One grid with a candidate set ends at a whole hexagon and covers both seams. The cell numbers of layer 3 are those of the first of the three grids.

### Deviations from the paper

The paper proves security for a single pair in which no two parties collude. It derives r from the counter alone, keeps one counter per pair, lets only A check whether a counter is fresh, and runs one instance per test. In a system with many pairs that is not enough:

- **Same r in two pairs:** Two peers of B with the same counter value obtain `r·(a - b)` and `r·(c - b)` with the same r. From these follow r and b. That is why r depends on more than the counter. The `pair_id`, the direction and the entry enter the PRF. If the application chose the `pair_id`, two colluding peers could ask for the same one, so the key exchange derives it from both identity keys and both messages of the exchange (section Authenticated key exchange). A `pair_id` of 128 bits would still leave a gap: a device starts two exchanges, and the two responders search for answers that give the same `pair_id` in both. That takes about 2^64 attempts. That is why a salt also enters r. B draws it itself for every batch, and no peer can influence it. Two pairs of B therefore get different r, even if they carry the same `pair_id`. Two batches have the same salt only by chance, with a probability of 2^-128 for each two batches.
- **Two answers to one batch:** A peer that sends two different `m_A` against the same `m_B` solves the same equations. That is why the server deletes B's batch after one answer.
- **Both directions with the same counter:** The server would see `a + k1` and `b + k1` and therefore `a - b`. That is why the direction and a separate chain enter the PRF.
- **Two batches with one counter:** A device that masks two cells with the same k1 and k2 shows the server how far it moved. `m_A - m_A'` is `a - a'`. Two `m_B` with the same r would give the server, which knows r, `b - b'`. Every batch of B has a salt of its own and therefore an r of its own, so k1 hides the difference of two of them. Three batches at one counter leave one equation in the three cells, and that is enough when only a few cells are plausible. The server has seen the batches by then, so its counter check comes too late for this. That is why a chain gives one batch per counter value. B's chain moves to the next counter value as soon as the batch exists, so a second call uses a new k1 and k2. A's chain records that its counter is used, also in its exported form, and a second call fails with `StaleCounter`. After a network error the device sends the stored batch again. The application stores the exported chain before it sends the batch.
- **Old counter after a restore:** The library cannot see that a chain was copied. A device that starts from a backup with an old counter would use k1 and k2 again, and so would a second device with a copy of the chain. For B the salt covers one such repeat: two batches with the same k1 and k2 tell the server nothing about the cells. A third one does, and for A there is no such protection. That is why the server rejects counters that do not increase. Such a device must not continue the old chain and runs a new key exchange.
- **Batches:** A batch runs n instances at one counter, each with masks from a PRF input of its own. B puts the same cell into every entry that is not a canary. Under the PRF assumption the masks of the entries are independent, so the server sees 2n values that it can simulate without the cells, and A learns for each entry only whether its value equals B's. `finish` combines these bits into one. An honest A learns only whether B's cell is one of its candidates, and a malicious A whether it is one of K values of its choice.
- **Canaries:** The paper assumes a server that follows the protocol. A server that adds `δ ≠ 0` to `m_A,i` turns `z_i` into `r_i · δ ≠ 0`. If the entry is a canary, A detects the change. The server cannot compute the canary positions, so A detects one shifted entry with probability C/n and a shift of every entry always. A malicious B can make a canary fail by itself, so a failure names no culprit.
- **Authenticated batches:** The paper leaves authentication to the channel. Every `ResponderBatch` and `InitiatorBatch` ends with a tag of its sender's day key (section Server keys), and the server derives the `pair_id` and the roles from the key exchange (section Binding to accounts).

These rules are the project's own definitions. The proof in the paper does not cover them. [PROOFS.md](PROOFS.md) collects proof sketches for parts of the project's own design. They are not machine-checked and were not reviewed by a third party.

### Binding to accounts

The server must know which account holds which role for a `pair_id`. Otherwise someone who knows a `pair_id` could use up a stored batch of B with a worthless batch, or block a direction for good with the largest counter value. The library derives the binding from messages that each client tags with its day key:

- **Registration:** After a key exchange of purpose `Peer`, each client sends a `PairRegistration` (`pet::registration`): the identity keys of initiator and responder in role order, the `InitMsg`, the `RespMsg` without its HMAC field, the UTC day of its server key and a tag of that key. `server_register` checks the tag with the server key of the account the message arrived over. It checks that the identity key of this account is one of the two the registration names and that the two differ. The account's identity is the one its server key keeps from the exchange of purpose `Server` (`ServerKey::peer`), not a key the account or the application names, so nobody can register under someone else's public identity key. It computes the transcript and the `pair_id` from the registration, exactly as the clients do. The first registration of a `pair_id` binds nothing, and the application stores it with its sender. When the other named identity sends a registration with the same content, the call returns a `PairBinding`: the `pair_id` and the fingerprints of initiator and responder. A registration from a third identity fails with `AuthFailed`, and one with other content fails with `Malformed`.
- **Roles:** The initiator is the side that sent the `InitMsg`. In direction `0x00` the initiator responds. The `PairKey` carries the role (`PairKey::initiator`), and `pet::chains` returns the chain in which the side responds and the one in which it asks. Each `ChainKey` keeps its role as a flag, and a role never changes: `responder_batch` refuses the asking chain, and `initiator_batch` and `finish` refuse the responding one, each with `InvalidConfig`. A device that swapped its two chains would ask in the direction in which its peer asks, with the same masks. No application states a role: if both sides asked in the same direction, they would ask with the same k1, and the server would read the difference of their cells from `m_A,i - m_A',i`. `PairBinding::responder_of(direction)` names the identity that sends the `ResponderBatch` of a direction, `initiator_of(direction)` the one that sends the `InitiatorBatch` and receives the answer. No client states the `pair_id` or a role, so registrations cannot contradict each other. A peer with an accomplice cannot bind a pair that names someone else, because a transcript with other identity keys gives another `pair_id`.
- **Once:** A `pair_id` that is already bound is never bound again. The library stores no bindings: the application passes whether the `pair_id` is bound, and a bound one fails with `AuthFailed`.
- **Claim:** A pair key from an existing channel has no transcript the server could check (section Existing channel as an alternative). Each client then sends a `PairClaim` (`pet::claim`): the identity keys of initiator and responder in role order, the `pair_id`, the day and a tag. The role of the pair key puts the two identities in order, so two sides that took the same role send different claims and the pair is never bound. `server_claim` runs the same checks and binds once both named identities sent the same claim. A claimed `pair_id` is not derived from the identities. Anyone who knows it can send a claim that names the sender's own identity and another one. A server that keeps one waiting claim per `pair_id` and sender, as the reference server does, does not let such a claim block the honest ones. A peer that knows the `pair_id` can still bind it together with an accomplice before the honest partner claims it, and the partner's claim then fails. The peer already holds the pair key and gains nothing else, so this is a denial of service only.

The application on the server still has three duties:

- It checks every `ResponderBatch` with the server key of the account that `responder_of` names and every `InitiatorBatch` with the key of the account that `initiator_of` names, and accepts each only over that account's authenticated channel. It gives the answer only to the account that asked.
- It keeps one `PetServerState` per `pair_id` and direction.
- It stores the first registration or claim of each `pair_id` with its sender, and whether the `pair_id` is bound.

These rules are the project's own definitions.

### Server keys

Each client shares the key `k_C` with the server, from a key exchange of purpose `Server`. `ServerKey::new` turns it into a key per UTC day, `day = floor(unix_s / 86400)`, and erases `k_C`. A `PairKey` carries the purpose of its exchange: `ServerKey::new` refuses a key of purpose `Peer` and `pet::chains` one of purpose `Server`, both with `InvalidConfig`, so the key the server knows never becomes a pair key. A `PairKey` of purpose `Server` also carries the fingerprint of the identity key whose signature the exchange checked on the other side, and the `ServerKey` keeps it (`ServerKey::peer`). On the server that is the client: `server_register` and `server_claim` take the sender from it. The day keys are:

```latex
k_{C,d_0} = \operatorname{HMAC}\big(k_C,\; \text{libproximity/v5/server-start} \,\|\, d_0\big), \qquad k_{C,d} = \operatorname{HMAC}\big(k_{C,d-1},\; \text{libproximity/v5/server-step}\big)
```

```latex
k_{r,d} = \operatorname{HMAC}\big(k_{C,d},\; \text{libproximity/v5/pet-r}\big), \qquad k_{\mathit{auth},d} = \operatorname{HMAC}\big(k_{C,d},\; \text{libproximity/v5/pet-auth}\big)
```

`d_0` is the UTC day of the exchange as u32, and the client and the server must use the same one. `k_r` is the key of the blinding factors r of B's batches. `k_auth` is the key of the tags: a tag is HMAC-SHA-256 under `k_auth` over every byte of the message before the tag. Tags are compared in constant time, and a wrong one fails with `AuthFailed` without a change of the state.

`ServerKey::advance` moves the key to the day of the current time and erases the keys of the days before. One call moves at most 400 days, otherwise it fails with `Expired`, and the key is renewed with the chains anyway. A client creates a batch only with the key of the current day, otherwise `Expired`. The server advances its copy to its own clock first and passes `grace_s`, a required setting of at most 3600 seconds without a default value. For `grace_s` seconds after midnight UTC it keeps the key of the previous day. In the last 300 seconds before midnight UTC the server also accepts a message tagged with the key of the next day, for a device whose clock runs ahead. It derives that key with one step of the ratchet for the call and does not store it, so it holds no key of a day that has not begun. A message whose day is none of the current day, the previous day within the grace period, and the next day in those 300 seconds fails with `Expired`. The server computes `r_i` of a batch from B's key of the batch's day when the batch arrives (`server_store`), so answering it needs no day key of B and does not depend on `grace_s` (section Server state).

A later compromise of the server's key store therefore reveals no key of an earlier day, apart from the previous day during the grace period. The ratchet runs only forward: whoever holds a day key computes every later one until the key is renewed. The ratchet is the project's own definition.

### Server state

The server keeps one `PetServerState` per `pair_id` and direction. Each batch of B gets one answer only if the server never answers twice from the same state. The library stores nothing, so the application must ensure this. Four cases break it:

- **Parallel requests:** Two requests read the same state and both answer. The state carries a revision number that every change raises. The application stores a new state only if the stored one still has the revision the call started from, and sends the answer only after that write succeeded.
- **Answer before the write:** If the answer goes out and the write then fails, the old state still holds B's batch. The application writes first and answers afterwards.
- **Stale replica:** A replica that lags behind returns a state from before the last answer. The conditional write then fails, as long as it goes to the primary.
- **Rollback or restore:** A database that is rolled back or restored from a backup brings answered batches back, and the revision cannot show that. After a restore the application retires every pair whose state could have changed since the backup: it discards the state, refuses further batches for that `pair_id`, and both parties run a new key exchange.

The server also stores when each batch of B arrived and answers it only up to a maximum age `max_age_s` that the application sets. There is no default value. A peer therefore cannot test against an old position or save up batches: the state holds up to 32 open batches, and without the limit A could work through them later in one burst. With the client, `max_age_s` must be at least `2 · min_interval_s` (section The client). `server_store` computes the `r_i` of a batch with B's key of its day when the batch arrives and keeps them in the state until the answer. The answer therefore needs no day key, and `max_age_s` does not depend on `grace_s`. On success `server_eval` also drops every open batch of B that arrived more than `max_age_s` seconds ago, so the `r_i` of batches that can no longer be answered leave the state. A restored state also yields nothing once its batches are older than this age. The age is `at_unix_s` minus the arrival time, and it is 0 if the clock is earlier than the arrival time. If the server clock jumps back by t seconds, a batch therefore stays valid t seconds longer than `max_age_s`. The server refuses a clock that is far behind the newest time it has written; the reference server does so beyond 300 s (`ClockBehind`). The revision, the arrival time and the maximum age are the project's own definitions.

### Query budget

A can test at most as often as B uploads batches, because each batch from B allows exactly one answer. A chooses the values it sends freely. It needs neither to be near B nor to spoof a position, so every batch from B gives K guesses at any cells. A city of 415 km² has about 40 cells at s = 2000 m, where a hexagon covers about 10.4 km². With d = 1000 m and a margin of 500 m, K is 7. Without any prior knowledge A covers the city in 6 runs and hits the cell of B after about 3.4 runs on average. A hit names the cell: `finish` reports one bit, but A knows the masks and can compute which entry matched. At one run every 15 minutes that is less than an hour. After that, A follows B through the neighbouring cells, and B's cell changes at most once per `slot_s`.

The chain therefore carries a minimum interval that the application sets when it starts the chains, at least 300 s (`MIN_INTERVAL_S`); a shorter one gives `InvalidConfig`. At 300 s a peer tests at most 12 · K cells per hour. `responder_batch` refuses a second batch within this interval with `TooSoon`. B is the party this protects, so B's own clock is used. The application uploads on a fixed schedule and never because the position changed: batches after a cell change would show A, through the counters that the server reports, that B moved. The client does this (section The client).

The budget slows down guessing but does not prevent it. Compared with version 1 (section History), A finds the cell faster, with K guesses per run instead of one per grid, and ends at a coarser area: the cell itself, a hexagon of side s or a larger merged cell. At the smallest usable side length of about 1326 m that is about 4.6 km², at s = 2000 m about 10.4 km².

This area holds for one side length. The grids of two side lengths have different borders, so peers who see the same person in cells of different sizes, or one peer with several accounts, can intersect them. In a simulation with 60 random positions around Vienna, without the sticky rule and without merged cells, the median area fell from about 10.5 km² at s = 2000 m to about 4.8 km² with 2000 m and 2500 m, and to about 0.9 km² with seven side lengths from 1400 m to 5000 m. The application therefore uses one fixed `side_m` for every pair. The library sees one pair at a time and cannot check this. With one side length the cells of two pairs can still differ, because each pair has its own sticky cell; two different cells then show that the person is, or was at an earlier batch, near their common border.

`ChainKey::advance` steps to a counter and cannot step back; it skips up to 2^20 counters. An application that uses the chains without the client checks a counter the server reports against the slot the chain expects before it passes it on, or a server can use up the chain. The client derives its counters from the clock.

### The client

`pet::client::Client` runs both directions of one pair on a fixed schedule. It owns the chain in which the device responds, the chain in which it asks, and the device's `ServerKey`. `Client::new` takes the two chains of `pet::chains` in the order it returns them and the server key. It checks both roles: the first chain must be the one in which the device responds and the second the one in which it asks, otherwise `Client::new` fails with `InvalidConfig` and `Client::from_bytes` with `Malformed`. The role comes from the pair key: the device that started the exchange responds in direction `0x00` and asks in `0x01`.

Time is cut into slots of `min_interval_s` seconds of the chains, aligned to Unix time. In every slot `Client::tick` gives exactly one `ResponderBatch` and one `InitiatorBatch` of fixed sizes, whether or not there is a position, whether or not it changed, and whatever the last result was. A second call in the same slot, a clock that went back, or a call before `Client::next_tick_unix_s`, the start of the slot after the last batch, fails with `TooSoon`. The client keeps the slot of the last batch, not its second, so a late tick neither delays the next one nor leaves the server a lasting offset by which it could recognise the device across addresses. A tick pushed past the end of its slot skips that slot. The application ticks at the same offset into every slot, for example at its start. The call is all or nothing: on an error the client stays as it was.

On a phone the operating system does not run an application reliably every 300 s in the background. The application must not wake on location events such as a significant location change or a geofence: the upload would then follow movement, which is what the fixed schedule hides. A server-sent push at fixed times, the same for every device, can wake it. Slots the device misses, because it was off, offline or not woken, show the server gaps in its schedule; those gaps are metadata the design accepts.

The counter follows from the slot. In slot t the client responds at counter `t - t_0 + 2` and asks at `t - t_0 + 1`, the counter at which the peer responded in the slot before. `t_0` is the slot of `not_after` minus 30 days. Both devices must therefore use the same `not_after` and `min_interval_s`; the chain binds both (section Ratcheting the pair key), so with C > 0 a difference shows as `RunTampered` or a permanent `StaleCounter`. A missed slot never shifts the counters of the two devices against each other. The server answers a batch of A only while the matching batch of B is open, so `max_age_s` must be at least `2 · min_interval_s`. Both chains must have the same settings, otherwise `Client::new` fails with `InvalidConfig`. `min_interval_s` is at least 300 s (`MIN_INTERVAL_S`) in every chain, because `pet::chains` and `ChainKey::from_bytes` refuse a shorter one.

`Client::process` reads the server's answer completely and hands the result to a callback, once and only on success. A failed canary stops the client: every later slot fails with `RunTampered`, also after an export and an import. An answer for an earlier slot fails with `StaleCounter`, and the client goes on. `Client::export` holds both chains, the last cell of the device and its server key. The device stores it like a key, before it sends the batches, so a restart cannot use the same counters twice.

### Reacting to a match

The batches have the same size and timing whatever the result, and the application can undo that with one request. Whatever it does with a result must stay on the device. A local notification is fine. A request that only a match sends tells the server, and anyone who watches the connection, the result and with it that the two people are close. The same holds for anything else that depends on the result: fetching a profile picture, a log line that leaves the device, or a change of the next upload time.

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
| PRF in the equality test, ratchets of the pair key and the server key, tags of the batches | HMAC-SHA-256 | NIST SP 800-108, FIPS 198-1, FIPS 180-4 | Symmetric |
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

For the validity period, NIST SP 800-57 Part 1, Table 1 gives upper limits, which the application should keep. The library does not enforce them: `sign_bundle` accepts any period that does not end before it starts, and `verify_bundle` checks only that the time lies inside it. There, an identity key is a private signature key and is valid for 1 to 3 years. A static KEM key is a private static key-agreement key and is valid for 1 to 2 years. An ephemeral key is valid for exactly one exchange. libproximity treats the key chains from the pair key like a symmetric master key. They end after at most 30 days, and a new exchange replaces them (section Ratcheting the pair key). This mapping is the project's own classification. The application may set shorter periods. Start and expiry are stated in the signed key and are covered by the signature. The library rejects expired keys. The application must handle revocation before expiry. `SignedBundle::id` serves as its identifier for that: the SHA-384 value of the signed key without its two signatures. A valid signature has more than one encoding (ML-DSA signs hedged), so the signatures stay out.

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

`transcript` is `SHA3-256(pair_sep ‖ purpose ‖ IdentityKey_A ‖ IdentityKey_B ‖ InitMsg ‖ RespMsg')` and has 32 bytes. `pair_sep` is the string `libproximity/v1/pair`, and `RespMsg'` is the `RespMsg` without its HMAC field. `purpose` is one byte: `0x01` for an exchange between two parties and `0x02` for an exchange between a client and the server. The messages do not carry it. Each side names the purpose itself, and if the two sides name different ones, they derive different keys and the key confirmation fails. All inputs have fixed lengths. The pair key therefore depends on the purpose, on both identity keys and on both messages. The `pair_id` is the identifier of the pair. It consists of the first 16 bytes of `transcript`. A contributes a fresh ephemeral key and a fresh ciphertext, B two fresh ciphertexts, so neither side sets the value alone. The exchange returns the `pair_id` together with the pair key. The pair key also carries whether the other side's identity key was verified (section Checking identity keys). This derivation is the project's own definition.

The first 32 bytes are the confirmation key `KC_Key`, the second 32 bytes the pair key `k_AB`. SP 800-227 specifies this order in section 4.4.2. `KC_Key` serves only the confirmation and is deleted afterwards, as the standard requires.

`MAC_Data` follows the format in section 4.4.1: the label, the identity keys of both sides, and the ephemeral values of both sides. The ephemeral value of A is the whole `InitMsg`, that of B the whole `RespMsg` without its HMAC field. B carries the label for the decapsulating side, because B decapsulates the first ciphertext. A carries the label for the encapsulating side. SP 800-227 names exactly these two labels for a bilateral confirmation.

A side proves possession of its static key by being able to decapsulate the ciphertext addressed to it. Only then is its key confirmation correct. The ephemeral key is deleted after the exchange (SP 800-227, requirement RS6).

### Ratcheting the pair key

If `k_AB` stayed in use for the whole pairing, someone who records the server's messages and later captures a device could evaluate all old runs. The pair key is therefore used only once, to start one chain per direction, and is then deleted:

```latex
c_0 = \operatorname{HMAC}\big(k_{AB},\; \text{libproximity/v5/chain} \,\|\, \text{pair\_id} \,\|\, \text{direction} \,\|\, \text{side\_m} \,\|\, \text{radius\_m} \,\|\, \text{margin\_m} \,\|\, K \,\|\, C \,\|\, \text{not\_after} \,\|\, \text{slot\_s} \,\|\, \text{min\_interval\_s}\big), \qquad c_n = \operatorname{HMAC}\big(c_{n-1},\; \text{libproximity/v5/step}\big)
```

HMAC is HMAC-SHA-256. As soon as `c_n` is computed, the device deletes `c_{n-1}`. No earlier chain key can be computed from `c_n` as long as HMAC is a PRF. B advances its chain as soon as it has created its batch, and A as soon as it has read the answer of the server. After a finished run neither device holds `c_n`. If no answer reaches A, A keeps `c_n` until it advances the chain for a later run. If A skips counter values, A advances the chain by several steps, at most 2^20 in one call. A step to the counter value at which the chain already stands changes nothing, as long as that value has not given its batch. The largest 64-bit counter value is never used, so the step after a run always exists. The chain is the project's own definition. The server key is ratcheted separately, once per UTC day (section Server keys).

`pet::chains` takes the settings of the pair in a `PetConfig`, which has no default values. `side_m` is the side length s of the hexagons, `radius_m` the detection radius d and `margin_m` the margin of the sticky rule, at least 100 m (`MIN_MARGIN_M`) so the rule cannot be switched off, each as u32. K follows from them (section Candidate set), and C is the number of canaries. `not_after_unix_s` is the end of the chains, `slot_s` the slot of the sticky rule and `min_interval_s` the least time between two batches of a chain, a whole multiple of `slot_s`, otherwise `InvalidConfig`. Every batch therefore starts a new slot, and two batches never fall into one slot. All eight enter `c_0`: the lengths and `slot_s` and `min_interval_s` as u32, K and C as one byte each, `not_after_unix_s` as u64. Both sides must use the same values. If they do not, their masks differ and every run reads "no match". The canaries then fail with `RunTampered`, and with a different n the server rejects the batch with `Malformed`. With the client, different settings can also give different counters; the server then answers `StaleCounter` in every slot. The application therefore sees an error instead of a pair that never matches. A wrong setting therefore never produces a false match. A malicious peer can still make A read a match on purpose (section One run: a batch). The chain stores the settings and computes the cells of a position itself, so the application never passes a cell number. The chain also takes over from the pair key whether the peer was verified, and `ChainKey::peer_verified` reads it. `allow_unverified` is the only local setting: it does not enter `c_0`. Without it, `pet::chains` refuses a pair key whose peer was not verified with `InvalidConfig`.

A chain has an end. The application sets `not_after` when it starts the chains, at most 30 days later. After that `responder_batch` and `initiator_batch` fail with `Expired`, and the two parties run a new key exchange, which gives a new `k_AB`, a new `pair_id` and new chains. A stolen chain key ignores this limit, because its holder can compute the HMAC itself. The limit works because the honest side stops using the old chain. The device deletes the old chains only after the new exchange is confirmed, so an aborted exchange cannot cut the pair off. The server retires the old `pair_id` and never binds it again. The server key is renewed on the same schedule with an exchange of purpose `Server`.

The application stores chains and secret keys so that they cannot leave the device: on iOS in the keychain with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, on Android encrypted with a key from the Android Keystore and excluded from backups. Then no backup and no second device continues a chain. After a change of device the parties pair again. A chain also holds B's last cell, which is location data.

The time of the last batch and the last cell are local to the chain and not part of the derivation. The clocks of the two sides may differ. Every field of `PetConfig` except `allow_unverified` enters `c_0` (with K derived from them), so both sides must use the same values (see above). `allow_unverified` is local.

### Obligations from the standards

- Before the library encapsulates to a foreign ML-KEM key, it checks the key per FIPS 203, section 7.2. Before each decapsulation it checks the ciphertext per section 7.3. If a check fails, the call aborts with an error.
- The library fully validates every received P-384 point per SP 800-56A, section 5.6.2.3.3. RFC 9846 and RFC 10024 require this check for TLS.
- Random values need a generator with at least 256 bits of security. FIPS 203 requires this for ML-KEM-1024 and FIPS 204 for ML-DSA-87. libproximity takes them from the generator of the operating system, see section Random numbers.
- Intermediate values are deleted as soon as they are no longer needed (FIPS 203, section 3.3). The hash states that hold key material erase themselves when dropped. Two copies stay on the stack because the crates do not erase them: `hmac` 0.13 leaves the padded key block it builds when a key is set, and `ml-kem` 0.3.7 takes its seed by value. Neither copy is on the heap.
- ML-KEM does not report a wrong ciphertext as an error. FIPS 203 forbids outputting the internal rejection signal in any form. Whether both sides have the same key only shows in the key confirmation.
- According to FIPS 204, the context of an ML-DSA signature may be at most 255 bytes long. libproximity sets it to `libproximity/v2/bundle` for signed KEM keys and to `libproximity/v2/release` for the release signature. ECDSA has no context parameter. It signs `len(context) ‖ context ‖ message`, with the length as one byte, so no two pairs of context and message give the same input.

### Random numbers

FIPS 203 and FIPS 204 require random values from an approved generator with at least 256 bits of security strength. libproximity takes every random value directly from the generator of the operating system: key generation, encapsulation, ML-DSA signatures, and the salts, padding and values without a position of the equality test. ECDSA signs deterministically and needs no random value. The library keeps no generator state of its own, so a fork or a restored VM snapshot cannot duplicate one inside it.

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

Two ways let people detect a swapped key, and both lead to a verified peer. `ake::start` and `ake::respond` take the other side as a `Peer`:

| Constructor | Verified | Check |
| --- | --- | --- |
| `Peer::verified_by_qr(peer, scanned)` | Yes | In person, one device shows a QR code with `IdentityKey::fingerprint`, the SHA-384 value of its identity key (48 bytes). The other scans it, and the call compares it in constant time with the fingerprint of `peer`. A difference fails with `KeyChanged` |
| `Peer::verified_by_digits(peer, typed)` | Yes | At a distance, one device shows its own 30-digit block from `identity::own_digits`, and the person on the other side types it in. The call removes ASCII spaces and compares the rest in constant time with the block of `peer`. A difference fails with `KeyChanged` |
| `Peer::verified_by_pin(peer, pinned)` | Yes | Again, for the new key exchange when the chains end: `pinned` is the fingerprint the application stored after an earlier exchange with this peer that was itself verified by QR code or digits. The call compares it in constant time with the fingerprint of `peer` |
| `Peer::unverified(peer)` | No | None, the key as the server delivered it |

`own_digits` is meant for the own key. The library cannot stop an application from computing the block of a peer's key with `own_digits`, and it cannot see where typed digits came from. A verified status therefore depends on the application asking the person to type the digits read from the peer's screen. `identity::safety_number` gives 60 digits that are the same on both sides, from a hash over both fingerprints, so it holds neither block and copying it gives nothing to type. It is for display only and never leads to a verified status.

Chains end after at most 30 days, and a pair then needs a new key exchange. The application renews like this: it stores the fingerprint of the peer's key after a verified exchange, separate from fingerprints of unverified ones; at renewal it passes that fingerprint to `Peer::verified_by_pin`, which fails with `KeyChanged` if the server now delivers another key; and it starts the new chains with the old responding chain as `previous`. That uses the old chain up: it ends for good, also if the clock goes back later, so the peer gets one budget per pair and not one per chain. After a renewal with a shorter `min_interval_s`, the first tick of the client waits for the end of the old slot, at most one new interval, so no slot holds two batches. The application also deletes the stored export of the old chain, because an import would bring it back. A key that changed needs a new check by QR code or digits. The library cannot see where a pin came from: a pin stored after an unverified exchange would keep a swapped key verified.

The exchange carries the status into the `PairKey` (`PairKey::peer_verified`), and the chains take it over (`ChainKey::peer_verified`). An unverified peer is accepted by the key exchange, but `pet::chains` starts chains for it only with `allow_unverified` in the `PetConfig`, so an application allows such a pair explicitly. A `PairKey` from `PairKey::from_channel`, from an existing channel, is unverified and has the purpose `Peer`. `PairKey::from_channel` takes the role too: the side that drew `k_AB` and sent it is the initiator. `PairKey::export` writes the purpose, the verification and the role with the key, and `PairKey::from_bytes` reads them back, so an import cannot turn `k_C` into a pair key or change the role.

The block of one identity key: `h_1 = SHA-512("libproximity/v1/safety-number" ‖ fp)` and `h_i = SHA-512(h_{i-1} ‖ fp)` up to `h_5200`, where fp is the fingerprint. The first 30 bytes of `h_5200` form six numbers of 5 bytes each, big-endian. Each is reduced modulo 100,000 and written with five digits. The safety number: the two fingerprints sorted as byte strings, `fp_1 ≤ fp_2`, `h_1 = SHA-512("libproximity/v2/safety-number" ‖ fp_1 ‖ fp_2)` and `h_i = SHA-512(h_{i-1} ‖ fp_1 ‖ fp_2)` up to `h_5200`, then twelve numbers from the first 60 bytes in the same way.

30 digits per key hold about 99 bits. Someone who wants a key of their own with the same block must try about 2^99 keys, each with 5200 hash steps. The 60 digits of the safety number hold about 199 bits. An attacker in the middle needs keys with the same number on both sides, a collision, which takes about 2^99 attempts of 5200 hash steps each. A short code of 4 to 8 digits would not hold: the attacker can generate keys until the digits match. The construction follows the numeric fingerprint of Signal (libsignal, `fingerprint.rs`). It hashes the fingerprint instead of the key and no account identifier, because the library has no accounts. It is the project's own definition and not compatible with Signal.

The application pins the identity key of each contact. `identity::check_pin(pinned, peer)` returns the fingerprint to store, or fails with `KeyChanged` if the key differs from the pinned fingerprint. Without a pinned fingerprint it pins the key it is given. After `KeyChanged` the application stops the pairing. The only way back is a new `Peer::verified_by_qr` or `Peer::verified_by_digits` with the new key. The application must not offer a single tap that accepts the new key, because that is exactly what a server that swapped the key needs.

### Existing channel as an alternative

If the application already has an end-to-end encrypted channel, a device can send `k_AB` over it as 32 random bytes. The key is then as well protected as that channel. No exchange derives the `pair_id` in this case. The sending device draws 16 random bytes for it and sends them along, and it takes the role of the initiator (`PairKey::from_channel` with `drew_key`). A `pair_id` that the sender picks on purpose does not weaken the equality test, because r also depends on the salt that the responding device draws for every batch (see Same r in two pairs). Such a pair key counts as unverified (section Checking identity keys), and the server binds the pair through a `PairClaim`, which a peer with an accomplice can block (section Binding to accounts). For the Signal protocol with PQXDH, the specification (revision 3) says this means: protection against "harvest now, decrypt later", but no quantum-safe authentication and no protection against active attackers with a quantum computer.

### Release signature

The documentation of the package registries names no post-quantum signatures. NuGet requires an RSA certificate with at least 2048 bits, npm signs through Sigstore, and Maven Central requires GPG/PGP. Every libproximity release therefore also gets a signature file. It contains an ECDSA P-384 and an ML-DSA-87 signature over the SHA-384 checksums of all package files, with the context `libproximity/v2/release` (section Obligations from the standards). Both signatures must be valid. A release signature in format version 1 does not verify with this version of the library. The release workflow publishes nothing if the release key is missing or the signature does not verify. The public release key is in the source code repository and also in a second place that is independent of it. Otherwise someone who takes over only the repository could swap code and key at the same time. The secret release key is a secret of the release workflow. It is available only to a job of its own that runs no build: it gets the checksum file and the signing program, checks the program against the SHA-384 the job that built it reported, and signs. Build code of dependencies, such as Gradle plugins, npm scripts and `build.rs` files, runs in other jobs on other runners and never in the same process tree as the key. A compromised dependency of the signing program itself can still change the program before the job that builds it reports its hash; a key in a hardware module would close that gap. Someone who gains administrator rights on the repository can change the rules that protect the key and sign with the real key. The signature does not protect against that. It also does not protect against rollback: an old release with a known weakness keeps its valid signature, and the signature file names no newest version. Package managers and applications check versions themselves.

### Implementations in Rust

The table shows Rust crates for each scheme and what their documentation says about them.

| Scheme | Crate | Status according to the documentation |
| --- | --- | --- |
| ML-KEM-1024 | `ml-kem` 0.3.7 | FIPS 203 final, never independently audited. |
| ECDH and ECDSA on P-384 | `p384` 0.14.0 | Features `ecdh` and `ecdsa`. Never independently audited. One arithmetic core comes from the formally verified fiat-crypto. |
| ML-DSA-87 | `ml-dsa` 0.1.3 | FIPS 204 final, never independently audited. The documentation does not mention the context or the "hedged" variant. |
| SHA-2, SHA-3 and HMAC | `sha2` 0.11.3, `sha3` 0.12.0, `hmac` 0.13.0 | No statement about audits |
| MGRS and UTM | `geoconvert` 1.0.2 | Translation of a part of GeographicLib to Rust |
| Erasing secrets | `zeroize` 1.9.2 | Erases memory in a way that the compiler does not remove the step |
| Random values | `getrandom` 0.4.4 | Calls the operating system's source and prefers to abort rather than return insecure values |

No crate is designated as a validated cryptographic module, as SP 800-227 presupposes for secure use. Where a crate does not document a requirement, such as the context for ML-DSA or deterministic ECDSA, the implementation must meet and test it itself.

## Attack test suite

The `harness` test suite attacks a location API the way an attacker would. For each scenario it places the test account on several positions within the same cell, one after the other, and repeats the attack. A scenario passes if all answers of the API stay the same. Before each scenario a positive control runs the same attack with the test account far outside its cell. If the answers do not change, the API ignores the move or shows nothing about the account, and the scenario fails as inconclusive. The cell change scenario is also inconclusive if both points of the flip fall into the same cell. The attacker then cannot tell anything apart within the cell.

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
Grid::snap_sticky(&self, prev: Option<&StickyCell>, p: LatLng, margin_m: u32, at_unix_s: u64, interval_s: u32) -> Result<StickyCell, Error>  // change only in a new time slot and beyond the margin, None for the first position, a cell holds until the end of its slot in the interval stored with it
StickyCell::cell(&self) -> &Cell, StickyCell::slot(&self) -> u64, StickyCell::interval_s(&self) -> u32
StickyCell::to_bytes(&self) -> Vec<u8>, StickyCell::from_bytes(bytes: &[u8]) -> Result<StickyCell, Error>
Cell::reference(&self) -> String        // e.g. "18SUJ2306", the only thing the app stores
Cell::from_reference(reference: &str) -> Result<Cell, Error>   // only a reference that snap returns, a clipped square is Malformed
Cell::center(&self) -> GridPoint        // zone, easting, northing in metres
Cell::center_latlng(&self) -> Result<LatLng, Error>   // centre in degrees, WGS 84, not the position of a person
Cell::corners(&self) -> Result<[LatLng; 4], Error>    // SW, SE, NE, NW in degrees, WGS 84

// bands: no default values
Bands::new(upper_limits_m: &[u32]) -> Result<Bands, Error>
Bands::between(&self, a: &Cell, b: &Cell) -> Result<Band, Error>   // InvalidConfig if the lowest limit is below the cell size or the cells differ in size, Internal if a cell centre cannot be converted

// limits: stateless, no default values, the app stores LimitState and SybilState
LimitPolicy::new(config: LimitConfig) -> Result<LimitPolicy, Error>   // InvalidConfig for a missing threshold or a count threshold above 65534
check_move(p: &LimitPolicy, s: &LimitState, to: &StickyCell, at_unix_s: i64) -> (Decision, LimitState)   // only a cell from snap_sticky
check_query(p: &LimitPolicy, s: &LimitState, target: TargetId, at_unix_s: i64) -> (Decision, LimitState)   // from the cell check_move accepted last, deny without one
check_sybil(p: &LimitPolicy, s: &SybilState, account: AccountId, at_unix_s: i64) -> (bool, SybilState)   // one SybilState per target and device or network, true is the signal
LimitState::to_bytes(&self) -> Vec<u8>, LimitState::from_bytes(bytes: &[u8]) -> Result<LimitState, Error>   // SybilState likewise, empty input is a new state

// identity: ECDSA + ML-DSA-87, only for the hybrid signature
identity::generate() -> Result<(IdentityKey, IdentitySecret), Error>
identity::sign_bundle(id: &IdentitySecret, bundle: &PublicBundle,
                      not_before_unix_s: u64, not_after_unix_s: u64) -> Result<SignedBundle, Error>
identity::verify_bundle(id: &IdentityKey, signed: &SignedBundle, now_unix_s: u64) -> Result<PublicBundle, Error>
SignedBundle::id(&self) -> [u8; 48]   // SHA-384 of the signed key without its signatures, for revocation lists
SignedBundle::not_before_unix_s(&self) -> u64, SignedBundle::not_after_unix_s(&self) -> u64
IdentityKey::fingerprint(&self) -> [u8; 48]   // SHA-384 of the identity key, shown as a QR code
identity::own_digits(own: &IdentityKey) -> String   // 30 digits of the own key, typed in on the other side
identity::safety_number(own: &IdentityKey, peer: &IdentityKey) -> String   // 60 digits, the same on both sides, display only
identity::check_pin(pinned: Option<[u8; 48]>, peer: &IdentityKey) -> Result<[u8; 48], Error>   // KeyChanged if the key differs
Peer::verified_by_qr(peer: IdentityKey, scanned: &[u8; 48]) -> Result<Peer, Error>   // KeyChanged unless it matches
Peer::verified_by_digits(peer: IdentityKey, typed: &str) -> Result<Peer, Error>      // KeyChanged unless it matches
Peer::verified_by_pin(peer: IdentityKey, pinned: &[u8; 48]) -> Result<Peer, Error>   // renewal, pin of a verified exchange only
Peer::unverified(peer: IdentityKey) -> Peer
Peer::key(&self) -> &IdentityKey, Peer::is_verified(&self) -> bool
IdentitySecret::export(&self) -> Zeroizing<Vec<u8>>, IdentitySecret::from_bytes(bytes: &[u8]) -> Result<IdentitySecret, Error>

// pairing::kem: ECDH + ML-KEM-1024, derivation per SP 800-56C
kem::keypair() -> Result<(PublicBundle, SecretBundle), Error>
SecretBundle::export(&self) -> Zeroizing<Vec<u8>>, SecretBundle::from_bytes(bytes: &[u8]) -> Result<SecretBundle, Error>

// pairing::ake: authenticated exchange per SP 800-227, section 5.2.5
// applies between two parties and between client and server
// Purpose::Peer or Purpose::Server, both sides name the same one
ake::start(purpose: Purpose, own: &SecretBundle, own_signed: &SignedBundle, own_id: &IdentityKey, peer: &Peer,
           peer_signed: &SignedBundle, now_unix_s: u64) -> Result<(InitState, InitMsg), Error>                // A
ake::respond(purpose: Purpose, own: &SecretBundle, own_signed: &SignedBundle, own_id: &IdentityKey, peer: &Peer,
             peer_signed: &SignedBundle, msg: &InitMsg, now_unix_s: u64) -> Result<(RespState, RespMsg), Error>   // B
ake::finish(state: InitState, msg: &RespMsg) -> Result<(PairKey, PairId, ConfirmMsg), Error>   // A, the pair_id comes from the exchange
ake::confirm(state: RespState, msg: &ConfirmMsg) -> Result<(PairKey, PairId), Error>           // B
PairKey::from_channel(k: [u8; 32], drew_key: bool) -> PairKey   // k_AB from an existing channel: purpose Peer, unverified,
                                                                // initiator on the side that drew it
PairKey::initiator(&self) -> bool
PairKey::export(&self) -> Zeroizing<Vec<u8>>, PairKey::from_bytes(bytes: &[u8]) -> Result<PairKey, Error>   // with purpose, verification,
                                                                // role and, for k_C, the peer's fingerprint
PairKey::purpose(&self) -> Purpose             // Peer for k_AB, Server for k_C
PairKey::peer_verified(&self) -> bool          // the exchange ran with a verified Peer

// pairing::pet: equality test after Narayanan et al., protocol 2, in batches, with the deviations from layer 3
PetConfig { side_m: u32, radius_m: u32, margin_m: u32, slot_s: u32, canaries: u8, not_after_unix_s: u64, min_interval_s: u32,
            allow_unverified: bool }
PetConfig::max_candidates(&self) -> Result<u8, Error>                 // K, InvalidConfig for settings out of range
pet::chains(k_ab: PairKey, pair_id: PairId, config: &PetConfig, now_unix_s: u64, previous: Option<&mut ChainKey>)
    -> Result<(ChainKey, ChainKey), Error>                            // consumes k_AB of purpose Peer: (respond, ask) by its role,
                                                                      // previous: old responding chain (InvalidConfig for any other, Expired after its end), used up; at most 30 days
ChainKey::counter(&self) -> u64, ChainKey::direction(&self) -> u8, ChainKey::not_after_unix_s(&self) -> u64
ChainKey::entries(&self) -> usize                                     // n = K + C
ChainKey::peer_verified(&self) -> bool, ChainKey::tampered(&self) -> bool
ChainKey::advance(&mut self, to_ctr: u64) -> Result<(), Error>        // deletes the old chain keys, on an error the chain stays as it was
ChainKey::export(&self) -> Zeroizing<Vec<u8>>, ChainKey::from_bytes(bytes: &[u8]) -> Result<ChainKey, Error>   // keeps a chain across restarts
ServerKey::new(k_c: PairKey, day0: u32) -> Result<ServerKey, Error>  // consumes k_C of purpose Server, key of the UTC day day0
ServerKey::advance(&mut self, now_unix_s: u64, grace_s: u32) -> Result<(), Error>   // client: grace_s 0, server: its setting, at most 3600
ServerKey::day(&self) -> u32, ServerKey::peer(&self) -> [u8; 48]   // the identity the exchange authenticated
ServerKey::export(&self) -> Zeroizing<Vec<u8>>, ServerKey::from_bytes(bytes: &[u8]) -> Result<ServerKey, Error>
pet::responder_batch(chain: &mut ChainKey, key: &ServerKey, p: Option<LatLng>, now_unix_s: u64)
    -> Result<ResponderBatch, Error>                                  // B, the responding chain only (else InvalidConfig), then advances the chain by one step, TooSoon within the minimum interval
pet::initiator_batch(chain: &mut ChainKey, key: &ServerKey, p: Option<LatLng>, now_unix_s: u64)
    -> Result<InitiatorBatch, Error>                                  // A, the asking chain only (else InvalidConfig), one batch per counter
pet::server_store(b_key: &ServerKey, s: &PetServerState, b: &ResponderBatch, at_unix_s: u64)
    -> Result<PetServerState, Error>                                  // server, checks the tag, rejects old counters, keeps the time of arrival
pet::server_eval(a_key: &ServerKey, s: &PetServerState, a: &InitiatorBatch, at_unix_s: u64, max_age_s: u32)
    -> Result<(ServerBatch, PetServerState), Error>                   // server, consumes B's batch and drops every batch older than max_age_s, Expired beyond max_age_s
PetServerState::revision(&self) -> u64                                // raised by every change, for the conditional write
PetServerState::last_counter(&self) -> u64, PetServerState::pending(&self) -> Vec<u64>   // counters of B's open batches
PetServerState::to_bytes(&self) -> Zeroizing<Vec<u8>>, PetServerState::from_bytes(bytes: &[u8]) -> Result<PetServerState, Error>   // empty input is a new state, the stored r_i are secret
pet::finish(chain: &mut ChainKey, m: &ServerBatch) -> Result<bool, Error>   // A, the asking chain only (else InvalidConfig), a result advances the chain by one step, RunTampered if a canary fails
ResponderBatch::from_bytes(bytes: &[u8]) -> Result<ResponderBatch, Error>, ResponderBatch::as_bytes(&self) -> &[u8]   // InitiatorBatch, ServerBatch likewise
pet::registration(key: &ServerKey, initiator: &IdentityKey, responder: &IdentityKey, init: &InitMsg, resp: &RespMsg)
    -> PairRegistration                                               // client, after an exchange of purpose Peer
pet::claim(key: &ServerKey, own: &IdentityKey, peer: &IdentityKey, k_ab: &PairKey, pair_id: &PairId) -> PairClaim
                                                                      // client, key from an existing channel, order by the key's role
pet::server_register(key: &ServerKey, reg: &PairRegistration, at_unix_s: u64,
                     earlier: Option<(&PairRegistration, &[u8; 48])>, already_bound: bool)
    -> Result<Option<PairBinding>, Error>                             // server, the sender is key.peer(); binds once both named
                                                                      // identities sent the same registration
pet::server_claim(key: &ServerKey, claim: &PairClaim, at_unix_s: u64,
                  earlier: Option<(&PairClaim, &[u8; 48])>, already_bound: bool)
    -> Result<Option<PairBinding>, Error>                             // server, the same for a claim
PairRegistration::from_bytes(bytes: &[u8]) -> Result<PairRegistration, Error>, PairRegistration::pair_id(&self) -> PairId   // computed from the transcript
PairClaim::from_bytes(bytes: &[u8]) -> Result<PairClaim, Error>, PairClaim::pair_id(&self) -> PairId                        // as claimed
PairBinding::responder_of(&self, direction: u8) -> Option<[u8; 48]>, PairBinding::initiator_of(&self, direction: u8) -> Option<[u8; 48]>

// pairing::pet::client: both directions of one pair on a fixed schedule
Client::new(chains: (ChainKey, ChainKey), key: ServerKey) -> Result<Client, Error>   // the chains as pet::chains returns them
Client::renew(&mut self, k_ab: PairKey, pair_id: PairId, config: &PetConfig, now_unix_s: u64) -> Result<Client, Error>
                                                                      // after a new key exchange: pet::chains with the responding chain as previous, uses up self
Client::tick(&mut self, p: Option<LatLng>, now_unix_s: u64) -> Result<Outgoing, Error>   // one ResponderBatch and one InitiatorBatch per slot,
                                                                                          // and candidates_dropped
Client::process(&mut self, m: &ServerBatch, on_result: impl FnOnce(bool)) -> Result<(), Error>   // the result goes to the callback only
Client::next_tick_unix_s(&self) -> u64, Client::tampered(&self) -> bool
Client::export(&self) -> Zeroizing<Vec<u8>>, Client::from_bytes(bytes: &[u8]) -> Result<Client, Error>

// release: verify the signature file of a release
release::verify(checksums: &[u8], signature: &ReleaseSignature, key: &IdentityKey) -> Result<(), Error>
```

The server stores `PetServerState` per `pair_id` and direction and checks each batch with the server key of the account that holds the role (section Binding to accounts). The application stores the state that `server_eval` returns before it sends the answer, and only if the stored state still has the revision the call started from (section Server state). Otherwise two answers to the same batch of B can be forced.

`responder_batch` advances the chain by one step and deletes the chain key of the run. The batch cannot be created again, so B keeps it until it is sent. `initiator_batch` marks the counter of the chain as used. A second call at the same counter fails with `StaleCounter`. `finish` advances the chain by one step when it returns a result. On another error the chain stays as it was, and after `RunTampered` it refuses every call. A device that keeps its chains across restarts stores the exported chain after the call and before it sends the batch. The client does this for both chains in one export.

`start` and `respond` first verify both signatures of the other side and then the keys per FIPS 203 and SP 800-56A. Every step can fail. B receives the pair key and the `pair_id` only when A's confirmation is correct.

Secret types (`PairKey`, `SecretBundle`, `ChainKey`, `ServerKey`, `Client`) erase their memory when they go out of scope and cannot be printed or serialized, except through an explicit export function.

### C ABI

All bindings call the same C functions. Every function returns a status code, data flows through byte buffers, and the library frees its own memory itself. A secret key crosses the C ABI as the opaque handle `lp_secret`: the secret of an identity key, the secret of a KEM key pair, the pair key `k_AB`, the key `k_C` of an exchange with the server, and the daily server key of the equality test. Its bytes leave the library only through `lp_secret_export`. A binding hands an export to its runtime as a plain byte array; the library erases its own buffer, the application erases the array. The client of section The client crosses it as the opaque handle `lp_client`, which holds both chains of a pair and a copy of the server key; `lp_pet_client_renew` replaces it after a new key exchange. `lp_ake_finish` and `lp_ake_confirm` return the agreed key as such a handle; `lp_pet_chains` and `lp_pet_server_key_new` take the key out of it. A panic inside the library does not end the calling process: the function returns `Internal`. On a target that cannot unwind, such as WebAssembly, a panic becomes a trap: the call throws a `WebAssembly.RuntimeError` and does not return `Internal`. The instance stays loaded and still accepts calls, but the library gives no guarantee for its state after a trap. The application must discard the instance and load a new one.

No handle is thread-safe: a handle must not be used by two threads at the same time, and must not be freed while another call uses it. An input of length 0 is empty whatever its pointer; a length above `PTRDIFF_MAX` gives `Malformed`. An empty output buffer has length 0 and a pointer that is not null but must not be read. A flag parameter of type `uint8_t` is 0 or 1, any other value gives `InvalidConfig`. `lp_abi_version` reports `LP_ABI_VERSION`, which is raised by one with every change of a function, a type or a constant of the header. A binding that loads the library at run time compares it with the version it was built for and refuses another.

```c
typedef struct { uint8_t *ptr; size_t len; } lp_buffer;

#define LP_ABI_VERSION 2

int32_t lp_abi_version(uint32_t *version_out);
int32_t lp_grid_snap(uint32_t precision_m, double lat, double lng, lp_buffer *cell_ref_out);   /* default of the bindings: 10000 */
/* centre of a cell in degrees, WGS 84. The same for everyone in the cell and not the position of a person, who
   can be up to 2.5 cell sizes away at a zone boundary. Show it on a map as approximate. */
int32_t lp_cell_center(const char *cell_ref, double *lat_out, double *lng_out);
/* corners of the square of a cell in degrees, WGS 84: SW, SE, NE, NW, each as latitude and longitude. At a zone
   boundary a position of the cell can lie outside of the square. */
int32_t lp_cell_corners(const char *cell_ref, double lat_lng_out[8]);
/* lp_grid_snap and lp_cell_center in one call */
int32_t lp_grid_snap_center(uint32_t precision_m, double lat, double lng, lp_buffer *cell_ref_out,
                            double *center_lat_out, double *center_lng_out);
int32_t lp_grid_snap_sticky(uint32_t precision_m, const uint8_t *prev, size_t prev_len, double lat, double lng,   /* prev: a StickyCell, empty for the first position */
                            uint32_t margin_m, uint64_t at_unix_s, uint32_t interval_s, lp_buffer *sticky_out, lp_buffer *cell_ref_out);
/* band_out equal to n means: beyond the largest limit. limits_m is aligned for uint32_t, else Malformed (3);
   n is 1 to 255, else InvalidConfig (2). */
int32_t lp_bands_between(const uint32_t *limits_m, size_t n,
                         const char *cell_ref_a, const char *cell_ref_b, uint8_t *band_out);

/* Layer 3 and the release signature: only with the Cargo feature pairing, on by default in libproximity-ffi. */

typedef struct lp_ake_state lp_ake_state;   /* opaque, contains secret values */
typedef struct lp_chain lp_chain;           /* opaque, chain key of one direction */
typedef struct lp_secret lp_secret;         /* opaque, a secret key of one of the five kinds below, erased when freed */
typedef struct lp_client lp_client;         /* opaque, both chains of a pair and the server key on a fixed schedule, erased when freed */

#define LP_SECRET_IDENTITY   1   /* the secret of an identity key */
#define LP_SECRET_KEM        2   /* the secret of a KEM key pair */
#define LP_SECRET_KEY        3   /* k_AB: its export, 37 bytes; a key from another channel comes through lp_secret_from_channel */
#define LP_SECRET_SERVER_KEY 4   /* the daily server key of the equality test */
#define LP_SECRET_SERVER_EXCHANGE_KEY 5   /* k_C from a key exchange of purpose LP_PURPOSE_SERVER: its export, 85 bytes */

#define LP_PURPOSE_PEER    1   /* two parties agree on a pair key */
#define LP_PURPOSE_SERVER  2   /* a client and the server agree on the key behind the server key */

/* How the peer's identity key was checked, with the proof the key exchange takes. */
#define LP_PEER_UNVERIFIED 1   /* not at all: the key as the server delivered it. The proof is empty. */
#define LP_PEER_QR         2   /* the proof is the 48-byte fingerprint scanned from the peer's QR code */
#define LP_PEER_DIGITS     3   /* the proof is the 30-digit block typed from the peer's screen, UTF-8, spaces ignored */
#define LP_PEER_PIN        4   /* the proof is the 48-byte fingerprint pinned after an earlier verified exchange with the peer */

/* secrets. lp_secret_import loads what lp_secret_export returned. kind is one of the LP_SECRET_ values, any
   other value gives InvalidConfig (2). An exported key (37 bytes, 85 for k_C) carries its purpose, whether its
   peer was verified, its role and, for k_C, the fingerprint of the identity key the exchange authenticated on
   the other side. The flags and the fingerprint are not integrity-protected: store exports where only the
   application can write. kind must name the same purpose, LP_SECRET_KEY for k_AB and
   LP_SECRET_SERVER_EXCHANGE_KEY for k_C, otherwise InvalidKey (5). lp_secret_from_channel loads k_AB from an
   existing end-to-end encrypted channel: 32 bytes one side drew and sent there. drew_key is 1 on that side,
   which takes the role of the initiator, and 0 on the other; another value gives InvalidConfig (2). Such a key
   counts as unverified. */

int32_t lp_secret_import(uint8_t kind, const uint8_t *secret, size_t secret_len, lp_secret **secret_out);
int32_t lp_secret_from_channel(const uint8_t key[32], uint8_t drew_key, lp_secret **secret_out);
int32_t lp_secret_export(const lp_secret *secret, lp_buffer *secret_out);   /* store the bytes like a key */
void    lp_secret_free(lp_secret *secret);

/* identity and KEM keys */

int32_t lp_identity_generate(lp_buffer *public_out, lp_secret **secret_out);
int32_t lp_identity_sign_bundle(const lp_secret *id_secret, const uint8_t *bundle, size_t bundle_len,
                                uint64_t not_before_unix_s, uint64_t not_after_unix_s, lp_buffer *signed_out);
int32_t lp_identity_verify_bundle(const uint8_t *id_public, size_t id_len,
                                  const uint8_t *signed_bundle, size_t signed_len, uint64_t now_unix_s);
/* The id of a signed bundle: SHA-384 of the signed key without its two signatures. It names the key, for
   example in a revocation list. Reads only the format and checks no signature. */
int32_t lp_identity_bundle_id(const uint8_t *signed_bundle, size_t signed_len, uint8_t id_out[48]);
/* SHA-384 of the identity key: the content of the QR code that the peer scans. */
int32_t lp_identity_fingerprint(const uint8_t *id_public, size_t id_len, uint8_t fingerprint_out[48]);
/* 60 digits, the same whichever key is own_id. For display only: it never makes a peer verified. */
int32_t lp_identity_safety_number(const uint8_t *own_id, size_t own_len, const uint8_t *peer_id, size_t peer_len,
                                  lp_buffer *number_out);
/* The 30-digit block of the own key, for display on the own screen. The peer types it in (LP_PEER_DIGITS). */
int32_t lp_identity_own_digits(const uint8_t *own_id, size_t own_len, lp_buffer *digits_out);
/* Checks a peer's key against the fingerprint pinned at an earlier exchange and writes the fingerprint to store.
   Without a pin (has_pinned 0, pinned may be NULL) the key is pinned now. KeyChanged (14) if it differs. */
int32_t lp_identity_check_pin(uint8_t has_pinned, const uint8_t pinned[48], const uint8_t *peer_id, size_t peer_len,
                              uint8_t fingerprint_out[48]);

int32_t lp_kem_keypair(lp_buffer *public_out, lp_secret **secret_out);

/* authenticated key exchange. purpose is one of the LP_PURPOSE_ values, any other value gives InvalidConfig (2).
   Both sides must name the same purpose, or the exchange fails with ConfirmationFailed (7). peer_kind is one of
   the LP_PEER_ values, any other value gives InvalidConfig (2). A QR or pin proof that is not 48 bytes, a digits proof that is not UTF-8, or any proof given
   for LP_PEER_UNVERIFIED gives Malformed (3); a proof that does not match the peer's key, and digits of the wrong
   length, give KeyChanged (14).
   The agreed key, and the chains made from it, are verified only if the peer is.

   lp_ake_finish and lp_ake_confirm return the agreed key as a secret of the kind LP_SECRET_KEY, or
   LP_SECRET_SERVER_EXCHANGE_KEY for LP_PURPOSE_SERVER, and the identifier of the pair. lp_pet_chains takes
   both, lp_pet_server_key_new takes the key of an exchange with the server. A state of the other role and a message of the wrong length or type give Malformed (3) and leave
   the state as it was. Any other message uses up the state, which must still be freed: after
   ConfirmationFailed (7) the exchange starts again. */

int32_t lp_ake_start(uint8_t purpose, const lp_secret *own_secret, const uint8_t *own_signed, size_t own_signed_len,
                     const uint8_t *own_id, size_t own_id_len,
                     uint8_t peer_kind, const uint8_t *peer_id, size_t peer_id_len,
                     const uint8_t *peer_proof, size_t peer_proof_len, const uint8_t *peer_signed, size_t peer_signed_len,
                     uint64_t now_unix_s, lp_ake_state **state_out, lp_buffer *init_msg_out);
int32_t lp_ake_respond(uint8_t purpose, const lp_secret *own_secret, const uint8_t *own_signed, size_t own_signed_len,
                       const uint8_t *own_id, size_t own_id_len,
                       uint8_t peer_kind, const uint8_t *peer_id, size_t peer_id_len,
                       const uint8_t *peer_proof, size_t peer_proof_len, const uint8_t *peer_signed, size_t peer_signed_len,
                       const uint8_t *init_msg, size_t init_len, uint64_t now_unix_s,
                       lp_ake_state **state_out, lp_buffer *resp_msg_out);
int32_t lp_ake_finish(lp_ake_state *state, const uint8_t *resp_msg, size_t resp_len,
                      lp_secret **key_out, uint8_t pair_id_out[16], lp_buffer *confirm_msg_out);
int32_t lp_ake_confirm(lp_ake_state *state, const uint8_t *confirm_msg, size_t confirm_len,
                       lp_secret **key_out, uint8_t pair_id_out[16]);
void    lp_ake_state_free(lp_ake_state *state);

/* server key: the key a client shares with the server, ratcheted once per UTC day. */

/* Takes the key of an exchange of purpose LP_PURPOSE_SERVER out of k_c: the handle is used up and must still
   be freed. day0 is the UTC day of the exchange, unix_s / 86400, the same on client and server. server_key_out
   is a secret of the kind LP_SECRET_SERVER_KEY. A key of purpose LP_PURPOSE_PEER gives InvalidConfig (2). On
   an error k_c keeps the key. */
int32_t lp_pet_server_key_new(lp_secret *k_c, uint32_t day0, lp_secret **server_key_out);
/* Moves the key to the UTC day of now_unix_s. grace_s: time after midnight for which the key of the previous day
   stays, at most 3600; a client passes 0. InvalidConfig (2) for a larger grace_s, Expired (11) more than 400
   days ahead. On an error the key stays as it was. */
int32_t lp_pet_server_key_advance(lp_secret *server_key, uint64_t now_unix_s, uint32_t grace_s);
int32_t lp_pet_server_key_day(const lp_secret *server_key, uint32_t *day_out);
/* The 48-byte fingerprint of the identity key the exchange of purpose LP_PURPOSE_SERVER authenticated on the other
   side: on the server the client's. The server stores the account under it; lp_pet_server_register and
   lp_pet_server_claim take the sender from it. */
int32_t lp_pet_server_key_peer(const lp_secret *server_key, uint8_t fingerprint_out[48]);

/* private equality test */

/* Settings of the chains of a pair, no default values. Every field but allow_unverified enters the chain keys and
   must be the same on both sides. side_m 1000 to 20000; radius_m at least 1000; canaries K
   (lp_pet_max_candidates) to 16; margin_m at least 100; not_after_unix_s after the start and at most 30 days later;
   slot_s not 0; min_interval_s a whole multiple of slot_s and at least 300. allow_unverified 1 starts chains from a key whose peer was not verified, 0
   refuses them with InvalidConfig (2); other values give InvalidConfig. Use one side_m for every pair of the
   application: peers who see a person in cells of different sizes can intersect them. */
typedef struct {
    uint32_t side_m;
    uint32_t radius_m;
    uint32_t margin_m;
    uint32_t slot_s;
    uint8_t  canaries;
    uint64_t not_after_unix_s;
    uint32_t min_interval_s;
    uint8_t  allow_unverified;
} lp_pet_config;

/* K, the largest number of candidate cells of the settings. A batch has K + canaries entries.
   InvalidConfig (2) for settings out of range. */
int32_t lp_pet_max_candidates(const lp_pet_config *config, uint8_t *k_out);
/* Takes the pair key out of k_ab: the handle is used up and must still be freed. respond_out is the chain in which
   this side responds, ask_out the one in which it asks; the role comes from the key, and the initiator responds in
   direction 0. previous: after a new key exchange the old responding chain, whose sticky cell and time of the last
   batch the new one keeps, cut back to now_unix_s, else NULL; pass it at every renewal. On success previous is used
   up for good and gives Expired (11), also if the clock goes back; delete its stored export too. A previous chain
   that is an asking chain, never sent a batch or has another side_m or slot_s gives InvalidConfig (2), as does a key
   of purpose LP_PURPOSE_SERVER and a verified previous with a k_ab whose peer was not verified, also with
   allow_unverified 1. Each chain keeps its role: lp_pet_responder_batch refuses the asking chain,
   lp_pet_initiator_batch and lp_pet_finish the responding one, with InvalidConfig (2). On an error, for example InvalidConfig (2), k_ab keeps the key and
   previous stays as it was. A previous chain after its end, from an earlier renewal or its own end, gives
   Expired (11): run the new key exchange before the end of the chains. */
int32_t lp_pet_chains(lp_secret *k_ab, const uint8_t pair_id[16], const lp_pet_config *config, uint64_t now_unix_s,
                      lp_chain *previous, lp_chain **respond_out, lp_chain **ask_out);
/* A step to the current counter does nothing as long as that counter has not given its batch. A step cannot be undone
   and may skip up to 2^20 counters: check a counter the server reports against the slot the chain expects before
   calling this, or a server can use up the chain. RunTampered (16)
   on a tampered chain. On an error the chain stays as it was. */
int32_t lp_pet_chain_advance(lp_chain *chain, uint64_t to_ctr);
/* entries_out: K + canaries. peer_verified_out: the key exchange ran with a verified peer. tampered_out: a canary
   failed and every later call gives RunTampered (16); the parties need a new key exchange. */
int32_t lp_pet_chain_status(const lp_chain *chain, uint64_t *counter_out, uint8_t *direction_out,
                            uint64_t *not_after_unix_s_out, uint8_t *entries_out, bool *peer_verified_out,
                            bool *tampered_out);
/* The export holds B's last cell: store the bytes like a key, on the device only. */
int32_t lp_pet_chain_export(const lp_chain *chain, lp_buffer *chain_out);
int32_t lp_pet_chain_import(const uint8_t *chain_bytes, size_t chain_len, lp_chain **chain_out);
void    lp_pet_chain_free(lp_chain *chain);
/* B. server_key: B's server key of today. With has_position 1 the batch holds the own sticky cell of lat and lng,
   with 0 a value that matches nothing. Upload on a fixed schedule, never because the position changed.
   The call moves the chain to the next counter and erases the chain key of this run, so the batch cannot be
   created again: keep it until it is sent. RunTampered (16) on a tampered chain, InvalidConfig (2) for an asking
   chain, Expired (11) after the end of
   the chain or with a key of another day, TooSoon (13) within the minimum interval. On an error the chain
   stays as it was. */
int32_t lp_pet_responder_batch(lp_chain *chain, const lp_secret *server_key, uint8_t has_position, double lat, double lng,
                               uint64_t now_unix_s, lp_buffer *batch_out);
/* A. Advance the chain to B's counter first. server_key: A's server key of today. With has_position 0 the batch
   holds padding only and has the same size. A counter gives one batch: a second call gives StaleCounter (8).
   The chain stays at this counter until lp_pet_finish has read the answer. InvalidConfig (2) for a responding chain. */
int32_t lp_pet_initiator_batch(lp_chain *chain, const lp_secret *server_key, uint8_t has_position, double lat, double lng,
                               uint64_t now_unix_s, lp_buffer *batch_out);
/* Server. b_key: server key of the account that holds B's role, advanced to at_unix_s, the server's clock.
   AuthFailed (15) for a wrong tag, Expired (11) for a key day that is neither today, nor yesterday within the
   grace, nor tomorrow within the last 300 s before midnight UTC (a device clock that runs ahead), StaleCounter (8)
   for a counter that is not larger. */
int32_t lp_pet_server_store(const lp_secret *b_key, const uint8_t *state, size_t state_len,
                            const uint8_t *b_batch, size_t b_len, uint64_t at_unix_s, lp_buffer *state_out);
/* Server. a_key: server key of A's account, advanced to at_unix_s. The state holds the r of B's batch from
   lp_pet_server_store. A batch from B that arrived more than max_age_s seconds before at_unix_s gives Expired (11);
   an answer also drops every other batch of B older than that.
   Save state_out before the answer goes out, and only if the stored state still has the revision of state. Store
   the state like a key. */
int32_t lp_pet_server_eval(const lp_secret *a_key, const uint8_t *state, size_t state_len,
                           const uint8_t *a_batch, size_t a_len, uint64_t at_unix_s, uint32_t max_age_s,
                           lp_buffer *batch_out, lp_buffer *state_out);
/* Server. Number of changes of a state so far, 0 for an empty one. */
int32_t lp_pet_server_revision(const uint8_t *state, size_t state_len, uint64_t *revision_out);
/* Server. Counters of the batches from B that A can still answer, 8 bytes each, big-endian. */
int32_t lp_pet_server_pending(const uint8_t *state, size_t state_len, lp_buffer *counters_out);
/* A. close_out: one of A's candidate cells equals B's cell. A result moves the chain to the next counter.
   A failed canary gives RunTampered (16) and marks the chain: store its export then too. InvalidConfig (2) for a
   responding chain, Malformed (3) and StaleCounter (8) leave the chain as it was. */
int32_t lp_pet_finish(lp_chain *chain, const uint8_t *server_batch, size_t len, bool *close_out);

/* client: both directions of one pair on a fixed schedule. Slots are min_interval_s long and aligned to Unix
   time; every slot gives one batch in which the device responds and one in which it asks, of fixed sizes,
   with or without a position and whatever the last result was. An app that uploads uses the client; the chain
   functions above stay exported for tests and other channels. */

/* Takes the two chains of lp_pet_chains, in its order, and a copy of the server key, which stays in server_key.
   On success both chain handles are used up and must still be freed. The same handle twice gives Malformed (3);
   chains of different pairs or settings, or swapped chains, give InvalidConfig (2), and a server_key handle that
   holds no server key gives InvalidKey (5). On an error both chains stay in their handles. */
int32_t lp_pet_client_new(lp_chain *respond, lp_chain *ask, const lp_secret *server_key, lp_client **client_out);
/* The batches of the slot of now_unix_s. Send both, every slot. has_position: 1 with lat and lng, 0 without.
   candidates_dropped_out: the position had more candidate cells than K, so initiator_out holds padding only and
   cannot match; send it all the same. All or nothing: on an error the client stays as it was. Store
   lp_pet_client_export before the batches are sent. RunTampered (16) once a canary failed, Expired (11) after the
   end of the chains or after lp_pet_client_renew, also within the slot of the last batch, TooSoon (13) before
   lp_pet_client_next_tick (also a second call in the same slot). */
int32_t lp_pet_client_tick(lp_client *client, uint8_t has_position, double lat, double lng, uint64_t now_unix_s,
                           lp_buffer *responder_out, lp_buffer *initiator_out, bool *candidates_dropped_out);
/* Reads the server's answer to the own asking batch. close_out: one of the own candidate cells equals the peer's
   cell. Keep the result on the device: nothing the server or the network can see may depend on it. RunTampered
   (16) if a canary failed: the client refuses every later slot, also after export and import. StaleCounter (8)
   for an answer of an earlier slot and Malformed (3) for one of another pair leave the client as it was. */
int32_t lp_pet_client_process(lp_client *client, const uint8_t *server_batch, size_t len, bool *close_out);
/* Earliest Unix time at which lp_pet_client_tick gives the batches of the next slot. */
int32_t lp_pet_client_next_tick(const lp_client *client, uint64_t *next_unix_s_out);
/* tampered_out: a canary failed; the pair needs a new key exchange. */
int32_t lp_pet_client_tampered(const lp_client *client, bool *tampered_out);
/* After a new key exchange: takes the pair key out of k_ab as lp_pet_chains does, with the responding chain of
   client as previous, and copies the client's server key. The new client keeps the sticky cell and the time of the
   last batch. With a shorter min_interval_s its first tick waits for the end of the old slot.
   On success client is used up: lp_pet_client_tick on it gives Expired (11); free it and delete its
   stored export. A client after its end, renewed already or with ended chains, gives Expired (11): renew before
   the end. A client that never sent a batch, another side_m or slot_s, and the other errors of
   lp_pet_chains leave client and k_ab as they were; start a client that never sent a batch with lp_pet_chains
   and lp_pet_client_new instead. */
int32_t lp_pet_client_renew(lp_client *client, lp_secret *k_ab, const uint8_t pair_id[16], const lp_pet_config *config,
                            uint64_t now_unix_s, lp_client **client_out);
/* 309 or 349 bytes: both chains and the server key. Holds keys and the last cell: store it like a key, on the
   device only and excluded from backups. */
int32_t lp_pet_client_export(const lp_client *client, lp_buffer *client_bytes_out);
int32_t lp_pet_client_import(const uint8_t *client_bytes, size_t client_len, lp_client **client_out);
void    lp_pet_client_free(lp_client *client);

/* binding a pair to its two identities on the server */

/* Client, after a key exchange of purpose LP_PURPOSE_PEER: initiator_id sent init_msg, responder_id sent
   resp_msg. server_key: this client's server key of today. */
int32_t lp_pet_registration(const lp_secret *server_key, const uint8_t *initiator_id, size_t initiator_len,
                            const uint8_t *responder_id, size_t responder_len, const uint8_t *init_msg, size_t init_len,
                            const uint8_t *resp_msg, size_t resp_len, lp_buffer *registration_out);
/* Client, for a pair key from an existing channel. own_id is this client's identity key, peer_id the other side's;
   the role of k_ab, which stays in its handle, puts them in order. If both sides took the same role, the server
   never binds the pair. */
int32_t lp_pet_claim(const lp_secret *server_key, const uint8_t *own_id, size_t own_len, const uint8_t *peer_id,
                     size_t peer_len, const lp_secret *k_ab, const uint8_t pair_id[16], lp_buffer *claim_out);
/* Server. The pair_id under which to store a registration or claim and to look up an earlier one. */
int32_t lp_pet_registration_pair_id(const uint8_t *registration, size_t len, uint8_t pair_id_out[16]);
int32_t lp_pet_claim_pair_id(const uint8_t *claim, size_t len, uint8_t pair_id_out[16]);
/* Server. A registration from the account whose server key is server_key, advanced to at_unix_s. The sender is the
   identity that account's exchange with the server authenticated (lp_pet_server_key_peer). Without an earlier
   registration (has_earlier 0, its pointers may be NULL) bound_out is false: store the registration and the
   sender's fingerprint. With the stored registration of the same pair_id and that fingerprint (earlier_sender, 48
   bytes), bound_out is true once the two senders
   differ and sent the same content; the other outputs then hold the pair_id and the fingerprints of initiator
   and responder, otherwise zeros. In direction 0 the initiator responds, in direction 1 the responder.
   already_bound: this pair_id is bound. Expired (11) for a key day lp_pet_server_store refuses; AuthFailed (15) for a wrong
   tag, a sender the message does not name, one identity in both roles or a bound pair_id; Malformed (3) for
   other content. lp_pet_server_claim does the same for claims. */
int32_t lp_pet_server_register(const lp_secret *server_key,
                               const uint8_t *registration, size_t registration_len, uint64_t at_unix_s,
                               uint8_t has_earlier, const uint8_t *earlier_registration, size_t earlier_len,
                               const uint8_t *earlier_sender, uint8_t already_bound,
                               bool *bound_out, uint8_t pair_id_out[16], uint8_t initiator_out[48],
                               uint8_t responder_out[48]);
int32_t lp_pet_server_claim(const lp_secret *server_key,
                            const uint8_t *claim, size_t claim_len, uint64_t at_unix_s,
                            uint8_t has_earlier, const uint8_t *earlier_claim, size_t earlier_len,
                            const uint8_t *earlier_sender, uint8_t already_bound,
                            bool *bound_out, uint8_t pair_id_out[16], uint8_t initiator_out[48],
                            uint8_t responder_out[48]);

/* release */

int32_t lp_release_verify(const uint8_t *checksums, size_t checksums_len,
                          const uint8_t *signature, size_t signature_len,
                          const uint8_t *release_key, size_t key_len);

void    lp_buffer_free(lp_buffer buf);
```

The functions for `limits` follow the same pattern. `lp_limits_check_move` takes a `StickyCell` as bytes, and `lp_limits_check_query` takes no cell.

Layer 3 and the release signature exist only in a library built with the Cargo feature `pairing`. It is on by default in the crate `libproximity-ffi` and off in the crate `libproximity`. The browser package builds the C ABI without it, so a web page has layers 1 and 2 only. A peer is passed to `lp_ake_start` and `lp_ake_respond` as a kind (`LP_PEER_UNVERIFIED`, `LP_PEER_QR`, `LP_PEER_DIGITS`) and a proof; a proof that does not match gives `KeyChanged` and never falls back to an unverified peer. `lp_pet_server_register` and `lp_pet_server_claim` write zeros to their outputs when they bind nothing.

### Message format

All numbers are big-endian. Every format starts with a version byte and a type byte. Messages with keys or signatures, `PairRegistration` and `PairClaim` carry a suite byte between the two. The only suite is `0x01`: P-384, ML-KEM-1024, ML-DSA-87 and SHA3-256. A curve point is encoded uncompressed and is 97 bytes long. This representation and the order ECDH before ML-KEM match RFC 10024. RFC 9846 and BSI TR-03111 describe the same point representation: one byte with the value 4, followed by X and Y with 48 bytes each. The other sizes come from FIPS 203, Table 3 (ML-KEM-1024) and FIPS 204, Table 2 (ML-DSA-87). A KEM key consists of the curve point (97 B) and the ML-KEM-1024 key (1568 B). A ciphertext consists of the ephemeral curve point (97 B) and the ML-KEM-1024 ciphertext (1568 B). An ECDSA signature consists of r and s with 48 bytes each. This is the plain format from BSI TR-03111, section 5.2.1, which the guideline recommends for all applications. Times are seconds since 1970 as u64.

| Message | Layout | Size |
| --- | --- | --- |
| `IdentityKey` | Version `0x01` · suite · type `0x01` · curve point 97 B · ML-DSA-87 key 2592 B | 2692 B |
| `PublicBundle` | Version `0x01` · suite · type `0x03` · KEM key 1665 B | 1668 B |
| `SignedBundle` | Version `0x02` · suite · type `0x02` · `PublicBundle` 1668 B · valid from u64 · valid until u64 · ECDSA signature 96 B · ML-DSA-87 signature 4627 B | 6410 B |
| `InitMsg` | Version `0x01` · suite · type `0x04` · ephemeral KEM key 1665 B · ciphertext `c_B` 1665 B | 3333 B |
| `RespMsg` | Version `0x01` · suite · type `0x05` · ciphertext `c` 1665 B · ciphertext `c_A` 1665 B · HMAC-SHA-256 32 B | 3365 B |
| `ConfirmMsg` | Version `0x01` · suite · type `0x09` · HMAC-SHA-256 32 B | 35 B |
| `ReleaseSignature` | Version `0x02` · suite · type `0x0A` · ECDSA signature 96 B · ML-DSA-87 signature 4627 B | 4726 B |
| `LimitState` | Version `0x02` · type `0x0B` · end of lockout i64 · first accepted position: flag 1 B, then time i64 if the flag is 1 · last position: flag 1 B, then cell and time i64 if the flag is 1 · count u16, then per own cell: cell, time i64 · count u16, then per query: target 16 B, cell, time i64 | variable |
| `SybilState` | Version `0x01` · type `0x0C` · count u16, then per account: account 16 B, time i64 | 4 B + 24 B per account |
| `PetServerState` | Version `0x04` · type `0x0D` · flag 1 B, 1 once the state is bound to a pair · `pair_id` 16 B · direction 1 B · highest counter u64 · revision u64 · count 1 B, then per open batch of B: counter u64, time of arrival u64, n 1 B, n × value `m_B` 5 B, n × `r_i` 5 B | 37 B + (17 + 10n) B per open batch |
| `SecretBundle` | Version `0x01` · suite · type `0x0E` · P-384 secret key 48 B · ML-KEM-1024 seed 64 B | 115 B |
| `IdentitySecret` | Version `0x01` · suite · type `0x0F` · P-384 secret key 48 B · ML-DSA-87 seed 32 B | 83 B |
| `ChainKey` | Version `0x05` · type `0x10` · `pair_id` 16 B · direction 1 B · `side_m` u32 · `radius_m` u32 · `margin_m` u32 · `slot_s` u32 · K 1 B · C 1 B · `not_after` u64 · minimum interval u32 · time of the last batch u64 · last cell u32 · its slot u64 · counter u64 · flags 1 B (1 the counter has given its batch, 2 tampered, 4 peer verified, 8 has a last cell, 16 this side responds) · chain key 32 B | 110 B |
| `StickyCell` | Version `0x02` · type `0x11` · interval u32 · slot u64 · cell | 15 B + length of the reference |
| `ResponderBatch` | Version `0x03` · type `0x12` · `pair_id` 16 B · direction 1 B · counter u64 · day u32 · n 1 B · salt 16 B · n × value `m_B` 5 B · tag 32 B | 80 B + 5n B |
| `InitiatorBatch` | Version `0x03` · type `0x13` · `pair_id` 16 B · direction 1 B · counter u64 · day u32 · n 1 B · n × value `m_A` 5 B · tag 32 B | 64 B + 5n B |
| `ServerBatch` | Version `0x03` · type `0x14` · `pair_id` 16 B · direction 1 B · counter u64 · n 1 B · n × value `m` 5 B | 28 B + 5n B |
| `PairRegistration` | Version `0x03` · suite · type `0x15` · `IdentityKey` of the initiator 2692 B · `IdentityKey` of the responder 2692 B · `InitMsg` 3333 B · `RespMsg` without its HMAC field 3333 B · day u32 · tag 32 B | 12,089 B |
| `ServerKey` | Version `0x04` · type `0x16` · day u32 · fingerprint of the peer 48 B · day key 32 B · flag 1 B, then the key of the previous day 32 B and the end of its grace period u64 if the flag is 1 | 87 B or 127 B |
| `PairClaim` | Version `0x03` · suite · type `0x17` · `IdentityKey` of the initiator 2692 B · `IdentityKey` of the responder 2692 B · `pair_id` 16 B · day u32 · tag 32 B | 5,439 B |
| `Client` | Version `0x05` · type `0x18` · `ChainKey` in which the device responds 110 B · `ChainKey` in which it asks 110 B · `ServerKey` 87 B or 127 B | 309 B or 349 B |
| `PairKey` | Version `0x04` · type `0x19` · purpose (1 `Peer`, 2 `Server`) · 1 if the peer was verified, else 0 · 1 if this side is the initiator, else 0 · key 32 B, then for purpose `Server` the fingerprint of the peer 48 B | 37 B or 85 B |

Formats in version 1: `IdentityKey`, `PublicBundle`, `InitMsg`, `RespMsg`, `ConfirmMsg`, `SybilState`, `SecretBundle`, and `IdentitySecret`. Version 2: `SignedBundle`, `ReleaseSignature`, `LimitState` and `StickyCell`. Version 3: the formats of types `0x12` to `0x15` and `0x17`. Version 4: `PetServerState`, `ServerKey` and `PairKey`. Version 5: `ChainKey` and `Client`. The formats of layer 3 and the two signature formats accept only their current version, so no attacker can force a receiver back to an older one. The types `0x06` to `0x08` of version 1 of the equality test are no longer used.

The batches, `PairRegistration` and `PairClaim` go over the network. The flags and fingerprints in the stored formats are not integrity-protected: whoever can change a stored `PairKey` or `ChainKey` can mark it verified, so the application stores them where only it can write. `ChainKey::from_bytes` refuses an all-zero key without the tamper flag, the form a tampered chain is exported in. The application stores the other formats from type `0x0B` on: `LimitState`, `SybilState`, `StickyCell` and `PetServerState` on the server, `SecretBundle`, `IdentitySecret`, `ChainKey`, `ServerKey` and `Client` as secrets on the device, and `ServerKey` also on the server. In `LimitState`, `SybilState` and `StickyCell` a cell is one length byte followed by its MGRS reference, and times are seconds since 1970 as i64. The time of arrival in `PetServerState` and the times in `ChainKey` and `ServerKey` are u64. The day is the UTC day of the sender's server key, `floor(unix_s / 86400)`.

Both signatures in the `SignedBundle` cover the `PublicBundle` and the two times. The batches carry no suite byte. Their values are numbers modulo p and need 33 bits, that is 5 bytes. The receiver rejects values that are not smaller than p and an n outside 1 to 32. The server rejects an `InitiatorBatch` whose n differs from that of B's batch, and A a `ServerBatch` whose n differs from that of its chain. A tag is HMAC-SHA-256 under the sender's `k_auth` over every byte before it (section Server keys).

A changed message or storage format gets a new version byte. It also gets new domain labels whenever the derivation of a key or value changes; a format that only adds or moves fields keeps its labels.

### Error model

| Error | Code | Example |
| --- | --- | --- |
| `InvalidCoordinate` | 1 | Latitude outside ±90°, `NaN`, position outside the UTM range |
| `InvalidConfig` | 2 | Bands not ascending, a threshold of the limits is missing, a side length outside 1000 m to 20 km, a detection radius below 1000 m, `(d + margin) · σ_max` above `0.9 · s`, fewer canaries than K or more than 16, K + C above 32, a chain with `slot_s` 0, a margin below 100 m, a minimum interval that is not a whole multiple of `slot_s` or is below 300 s, a count threshold of the limits above 65534, a `previous` chain that is not a responding chain, never sent a batch or has another `side_m` or `slot_s`, a verified `previous` chain with a key whose peer was not verified, `responder_batch` on the asking chain, `initiator_batch` or `finish` on the responding one, or an end not after the start or more than 30 days ahead, `grace_s` above 3600, a client whose two chains differ or are not in the order responding, asking |
| `Malformed` | 3 | Message too short, wrong type, value not smaller than p, batches from A and B with different numbers of entries, another pair or direction than the state's |
| `UnsupportedVersion` | 4 | Unknown version byte, or an older version of a format of layer 3 or of a signature |
| `InvalidKey` | 5 | ML-KEM key fails the check per FIPS 203 section 7.2, curve point fails the check per SP 800-56A |
| `RandomFailure` | 6 | The operating system delivers no entropy for the random number generator |
| `ConfirmationFailed` | 7 | The key confirmation does not match |
| `StaleCounter` | 8 | Counter not larger than the last one, B's batch already evaluated, no open batch of B with A's counter, or a second batch from a chain at the same counter |
| `SignatureInvalid` | 9 | One of the two signatures is invalid |
| `UnsupportedSuite` | 10 | Unknown suite byte |
| `Expired` | 11 | The signed key is not yet valid or no longer valid, B's batch is older than the maximum age, a chain is used after its end, a batch's day is none of the current day, the previous day within the grace period, and the next day in the last 300 s before midnight UTC, or a server key moves more than 400 days |
| `Internal` | 12 | A defect inside the library, such as a cell centre that cannot be converted. The C ABI returns it when a function panics, including the panic of an ML-KEM encapsulation when the operating system delivers no random values (section Random numbers) |
| `TooSoon` | 13 | A chain gives a second batch within its minimum interval, or the client is called before `Client::next_tick_unix_s` |
| `KeyChanged` | 14 | A peer's identity key differs from the pinned fingerprint, or a scanned fingerprint or typed digits do not match the key |
| `AuthFailed` | 15 | The tag of a batch, registration or claim does not match the sender's key, a sender that the registration or claim does not name, or a `pair_id` that is already bound |
| `RunTampered` | 16 | A canary entry of a run failed. A server or the peer changed the run, and the error names neither. The chain refuses every later call |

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
| Rust | Crate `libproximity` on crates.io, as a `.crate` file on the GitHub release or as a git dependency on the release tag | Cargo |
| .NET and MAUI | NuGet `LibProximity` | `csbindgen`, native libraries under `runtimes/<rid>/native/`, iOS statically through `__Internal` |
| Android | Maven AAR `at.lechner-systems:libproximity` | `uniffi`, `cargo-ndk` |
| iOS and macOS | Swift package with the `.xcframework` in the commit of the release tag, and as a zip file on the GitHub release | `uniffi` |
| Node.js | npm `@lechnersystems/libproximity` | `napi-rs` |
| Browser | npm `@lechnersystems/libproximity-wasm` | `wasm-pack` |

All packages are built in CI from the same commit. The crate goes to crates.io, the NuGet package to nuget.org, the npm packages to npmjs.com and the Maven package to Maven Central. The NuGet, npm and Maven packages also go to GitHub Packages of the source code repository. The crate file and the `.xcframework` are attached to the GitHub release as well. npmjs.com, nuget.org and crates.io accept uploads from the release workflow through trusted publishing with short-lived tokens. Maven Central offers no trusted publishing: the release workflow uploads there with a stored token and signs the files with an OpenPGP key. nuget.org adds its own signature to the package, so that file differs from the one listed in `SHA384SUMS`. The release signature with ML-DSA-87 and ECDSA P-384 covers the file `SHA384SUMS` on the GitHub release, which lists the checksums of the package files attached there. No package manager checks this signature: a check means comparing the installed package file with `SHA384SUMS` by hand. The Swift package takes the `.xcframework` from the commit of the release tag and not from the release. The signature covers the zip file of that `.xcframework`, so checking the Swift path means comparing the unpacked zip with the files in the tag commit. License: MPL-2.0 (Mozilla Public License, version 2.0). The copyleft applies per file. Someone who distributes the library, changed or not, must make its source files available under the MPL. The rest of an application keeps its own license, open or proprietary.

## Limitations and open questions

- The library has not been audited externally. According to their own documentation, the Rust crates it builds on are not independently audited, and none is a validated cryptographic module.
- The cell itself remains visible. The KU Leuven study considers even a grid of about 111 m insufficient in sparsely populated areas. The application chooses the cell size per region.
- The promise of layer 1 holds for a single query. A cell change reveals that a device crossed a boundary. The margin at a cell change only prevents the flipping. The fixed points in time only hide when within the slot the change happened.
- In layer 3, an authorized peer can test any cells, K guesses per batch from B, without a spoofed position. The minimum interval, which is also the schedule of the client, and the end of the chain slow that down and limit how long it lasts. They do not prevent it. A peer finds B's cell within a few runs, a hexagon of side s or a larger merged cell (section Query budget).
- A modified application of A sees which entry of a run matched, because A knows the masks `k2_i`. It learns B's hexagon in the run that hits it, and within ρ of B in one run, not only that B is close. `finish` reports one bit, but nothing inside the library can stop a changed client. Hiding the entry needs another protocol, for example one in which the server shuffles the entries or a private set intersection.
- A peer that tests often sees each change of B's cell. Version 1 of layer 3 had no margin and no slots and showed each change at the moment it happened, at a resolution of one sixth of a hexagon. Mitigated by the sticky rule and the single grid: B's cell changes at most once per `slot_s` and only beyond the margin, and the area a peer ends in is a whole hexagon (section Sticky cells in layer 3). The change itself stays visible.
- With the client, A's result refers to B's batch of the previous slot of the schedule, so a match can refer to where B was up to two `min_interval_s` earlier, and a peer that just came within d is found one slot later. Mitigated: `min_interval_s`, a whole multiple of `slot_s`, keeps B from sending a cell it has left by more than the margin.
- The values of K come from a sampled search over 16 side lengths and a set of latitudes, not from a proof for every side length and position. A larger set gives a batch of padding only, as without a position, and the client reports it locally in `Outgoing::candidates_dropped`. The slot then looks like every other one to the server, but that run cannot match. An error there would have left the slot without a batch and shown the server that the device is at such a position.
- A device clock that jumps ahead within the lifetime of the chains, for example through a spoofed GPS or network time, sets the time of B's last batch and the sticky slot into the future and moves the `ServerKey` ahead for good. The client then answers `TooSoon` or sends tags the server refuses, up to the end of the chains. A new key exchange heals the chains (`pet::chains` cuts the carried time back), but the library has no server time and cannot check the step of the `ServerKey`. The application should compare the device clock with the server's time before it advances the key.
- The floating-point functions `sin`, `cos` and `atan2` of different platforms can differ in the last digit. The tolerance of 1 mm covers ordinary positions. No test vectors check the tie-breaks at merged cells on all platforms (iOS, Android, Windows, WebAssembly). A difference there can leave a cell out of the candidate set and give a wrong "not close", though no position is revealed. This is an open question, not a known error.
- The conversion of a position into cells uses floating-point numbers and is not constant time. Its duration on the device depends on the position and on the number of candidate cells.
- Layers 1 and 2 compute on the server with positions in the clear. If an application uses them for the same parties as layer 3, the server knows their positions anyway. That the server learns nothing about the locations holds only if the positions of these parties do not reach it otherwise.
- In the browser the server also delivers the code. A server that sends a changed WebAssembly or JavaScript file reads positions and keys on the device, and nothing inside the library can prevent that. For a web client, the statement that the server learns no locations does not hold against its own server. The browser package offers only layers 1 and 2, not layer 3. A native application is not fundamentally different: whoever publishes it and its updates, often the operator of the server, can ship a version that reads positions and keys. Users of a native client therefore trust its publisher. Reproducible builds and app stores that show the publisher narrow this, but the library cannot close it.
- The conversion to MGRS relies on the crate `geoconvert` and through it on GeographicLib. It was not compared with the NGA formulas (NGA.SIG.0012).
- The rule for clipped squares, the margin at a cell change, the encoding of the hexagonal cells, the candidate set and the values of K, the canaries, the sticky rule in layer 3, and the binding of pairs to accounts are the project's own definitions.
- The deviations from the paper in layer 3 and the ratchets of the pair key and the server key are the project's own definitions. The proof in the paper does not cover them. [PROOFS.md](PROOFS.md) holds proof sketches for parts of them, not machine-checked proofs, and no third party has reviewed them.
- The primitives are standardized. What libproximity builds from them is its own design: the changes to the equality test, the batches and canaries, the chain, the exchange made of three KEM steps, and the reduction of the PRF output modulo p. The exchange follows the structure of the KEM-based exchange of Fujioka, Suzuki, Xagawa and Yoneyama (PKC 2012) and of Kyber.AKE (Bos et al., EuroS&P 2018), which have proofs, but its own combination has none. [formal/ake.spthy](formal/ake.spthy) is a Tamarin model of the exchange in the symbolic model with ideal primitives. It says nothing about the Rust code, the strength of the primitives or the equality test of layer 3, and a passing run is no proof of the implementation. The riskiest own parts, the batches, the canaries, the sticky rule and the candidate set, have neither a formal model nor an external review.
- No standard exists for the limits of layer 2. The speed rule relies on MaxPace. The other rules are the project's own definitions. The test suite must show their effect. Someone who runs a control account detects the quiet throttling.
- The limits of layer 2 slow an attacker down less than the table suggests. The speed rule compares cell centres, and a point can lie up to 2.5 cell sizes from the centre of its cell. A move therefore has 5 cell sizes free, 50 km with the default grid. The speed counts from every stored own cell of the last hour, so this distance is not granted again with every step, but it can be used again once the oldest cell leaves the state. The first position of an account is not checked at all; the optional `cold_start_s` only gives new accounts coarser answers for a while. The rule that counts is the number of own cells per target, and several accounts get around it, because the rule for several accounts only gives a signal. Repeated queries from the same cell are never counted. Someone who only watches over a long time therefore sees every cell change of a target, and with it the cells of home and work and the times in between. A state holds at most 1024 pairs of target and own cell within the query window. An account beyond that gets `deny` for every new pair until old entries expire.
- The speed rule measures the average speed since the last accepted position and since every stored own cell of the last hour. A flight is therefore locked out after some minutes even if the device reports often. A real journey faster than the threshold stays rejected after the lockout until enough time has passed for the distance: from Vienna to New York at 70 m/s that is about 27 hours. An application that raises the threshold to the speed of an aircraft loses the rule against probing nearby cells.
- A chain gives one batch per counter only within one copy of the chain. The library cannot see a backup or a second device. The application must make sure that such a copy is not continued. Stored as described in section Ratcheting the pair key, a chain has no backup and no copy. The salt of each batch protects B if a copy gives one second batch at a counter. It does not protect B from the third batch on, and it does not protect A.
- The chains protect only past runs. One chain key is enough to compute every later one. Someone who reads an exported `ChainKey` and records the server's messages can evaluate all later runs of that direction for as long as the chain is in use, at most 30 days. The export also holds B's last cell. A stolen chain key ignores the end of the chain. Only the honest side stopping and a new key exchange end it.
- A short comparison code for identity keys is not offered. Without an extra commitment round like ZRTP, an attacker in the middle can make two short codes match.
- A verified status depends on people. The library cannot see whether a scanned fingerprint or typed digits really came from the peer's screen, and an application that sets `allow_unverified` lets unverified pairs run. Most people do not compare keys. For them the statement that the server learns no location does not hold: a server that delivers the identity keys can swap them and learns both pair keys. Key transparency would help and is not part of the library. An application should make checking the identity key by QR code or digits the default way to pair, not an option, and set `allow_unverified` only where it accepts that risk. The safety number is for display only and never verifies a key. After `KeyChanged` the library cannot stop an application that accepts the new key without a new check.
- Version 1 did not authenticate the messages of the equality test. Mitigated: every batch carries a tag of its sender's day key, and the server derives the `pair_id` and the roles from the registrations. The application must still check each batch with the key of the account that holds the role, store the registrations and claims, and refuse a bound `pair_id`. Without that, someone who knows a `pair_id` can use up batches or block a direction.
- A claimed `pair_id` from an existing channel is not derived from the identities. A peer with an accomplice can bind it first and so block its honest partner. Without an accomplice, one account can block the pair until its claim expires, but only on a server that keeps one waiting claim per `pair_id`; the reference server keeps one per sender. This is a denial of service only.
- The server sees the metadata of the equality test: the `pair_id`, direction, counter, day, number of entries and salt of every batch, and when and how often a pair tests. With the binding to accounts it knows which accounts are paired. With the client the timing and size of the batches are fixed. The locations and the result stay hidden from it.
- No standard is known for the private proximity test. Layer 3 relies on a peer-reviewed paper from 2011. The protocol does not protect when the server colludes with one side.
- A server that colludes with one side includes the operator itself. An operator that controls an account paired with a user holds both roles and learns that user's cell in every run. The library cannot tell such an account from any other.
- The equality test of the paper assumes a server that follows the protocol. A server that adds a value δ to `m_A,i` before it answers makes A test the cell `a_i + δ` in that entry: A reads a match when `b = a_i + δ`. A server that also learns the result can test where B is relative to A. Mitigated by the canaries, which detect but do not prevent this: A detects each shifted entry with probability C/n and a shift of every entry always. Every pair has at least one canary. A detected change names no culprit, because a malicious B can make a canary fail too, and it ends the pair until a new key exchange. A server or a peer can use this to force new key exchanges.
- That the server does not learn the result holds for the messages of the test only. If the application acts differently after a match, for example sends a request only after a match, the server reads the result from that. The application must send the batches of every slot and behave the same toward the server whatever the result (section Reacting to a match).
- Version 1 did not ratchet the server key, so someone who captured it later could compute r for old runs. Mitigated by the daily ratchet: a captured day key gives no key of an earlier day, apart from the previous day during the grace period. It still gives every later day until the key is renewed. The locations then remain masked by k1 and k2. The ratchet only protects old days if the old keys are really gone: a server that stores its keys in a database keeps them in backups, the journal or the write-ahead log and old row versions. The effect is small, because r alone reveals no location. The state keeps the `r_i` of each open batch until its answer; they belong to that one batch, and the state is stored like a key.
- A malicious B can write a different cell into each entry and make A read a match. If B sees how A reacts, for example a message or a visible change in the app, B learns whether one of A's candidates was among the cells it sent and so tests A's cells. A false "nearby" can also serve social engineering. The application should not show B how A reacts to a match.
- SP 800-227 lists the authenticated exchange as an example, not as an approved protocol of its own. The format of the confirmation data is described there for one KEM step. Applying it to three steps is the project's own adaptation.
- The signatures bind the KEM keys to an identity key. The application must establish who an identity key belongs to. If it does not, an active server can swap identity keys and read along. The application also handles revocation before expiry.
- The application provides the channel to the server. The hybrid TLS group cannot be enforced everywhere. The BSI has announced it, but has not yet recommended it in TR-02102-2, version 2026-01.
- The BSI lists Brainpool curves in TR-02102-1. This design uses only P-384.
- NIST SP 800-224, the successor to FIPS 198-1, is still a draft. libproximity relies on FIPS 198-1.
- A formal approval requires a generator that is validated against the SP 800-90 series and FIPS 140. A documented indication of that exists only for Windows. The library cannot detect a restored VM snapshot. Protection there depends on fresh entropy from the operating system.
- Security category 5 protects the recorded key exchange. It does not help against guessing by an authorized peer, because only a few dozen to a few hundred cells are plausible in a city.
- ML-KEM-1024 and ML-DSA-87 make the messages larger. A signed static key has 6410 bytes.
- The application sets the band limits, the limit thresholds, margin and interval at a cell change, the query budget, the settings of a pair in layer 3, `grace_s` and `max_age_s`. The library prescribes no values for them. Only the cell size has a default.

## Sources

- [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf), NIST, 2024
- [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf), NIST, 2024
- [FIPS 186-5: Digital Signature Standard (DSS)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf), NIST, February 2023
- [FIPS 202: SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf), NIST, August 2015
- [FIPS 180-4: Secure Hash Standard (SHS)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf), NIST, August 2015
- [FIPS 198-1: The Keyed-Hash Message Authentication Code (HMAC)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.198-1.pdf), NIST, July 2008
- [NIST SP 800-224 (Initial Public Draft): Keyed-Hash Message Authentication Code (HMAC): Specification of HMAC and Recommendations for Message Authentication](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-224.ipd.pdf), draft, June 2024
- [NIST SP 800-227: Recommendations for Key-Encapsulation Mechanisms](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf), September 2025
- [NIST SP 800-56A Rev. 3: Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Ar3.pdf), April 2018
- [NIST SP 800-56C Rev. 2: Recommendation for Key-Derivation Methods in Key-Establishment Schemes](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Cr2.pdf), August 2020
- [NIST SP 800-57 Part 1 Rev. 5: Recommendation for Key Management: Part 1 – General](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf), May 2020
- [NIST SP 800-108r1: Recommendation for Key Derivation Using Pseudorandom Functions](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf), August 2022, updated February 2024
- [NIST SP 800-186: Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf), February 2023
- [NIST SP 800-90C: Recommendation for Random Bit Generator (RBG) Constructions](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90C.pdf), September 2025
- [NIST IR 8547: Transition to Post-Quantum Cryptography Standards](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf), October 2026
- [BSI TR-02102-1: Cryptographic Mechanisms: Recommendations and Key Lengths](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf?__blob=publicationFile), version 2026-01
- [BSI TR-02102-2: Use of Transport Layer Security (TLS)](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-2.pdf?__blob=publicationFile), version 2026-01
- [BSI TR-03111: Elliptic Curve Cryptography](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03111/BSI-TR-03111_V-2-1_pdf.pdf?__blob=publicationFile), version 2.10, June 2018
- [RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.txt), Proposed Standard, August 2026
- [RFC 9846: The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc9846.txt), Standards Track, July 2026
- [RFC 5639: Elliptic Curve Cryptography (ECC) Brainpool Standard Curves and Curve Generation](https://www.rfc-editor.org/rfc/rfc5639.txt), Informational, March 2010
- [NGA.STND.0037, version 2.0.0: Universal Grids and Grid Reference Systems](https://legallandconverter.com/files/NGA.STND.0037_2.0.0_GRIDS.pdf), National Geospatial-Intelligence Agency, 28 February 2014
- [FGDC-STD-011-2001: United States National Grid](https://www.fgdc.gov/standards/projects/usng/fgdc_std_011_2001_usng.pdf), Federal Geographic Data Committee, December 2001
- [IOGP Publication 373-7-2: Geomatics Guidance Note 7, part 2: Coordinate Conversions and Transformations including Formulas](https://www.iogp.org/wp-content/uploads/2019/09/373-07-02.pdf), September 2019
- [W3C Web Cryptography Level 2](https://www.w3.org/TR/2025/WD-webcrypto-2-20250422/), First Public Working Draft, 22 April 2025
- [KEM Combiners](https://eprint.iacr.org/2018/024), Giacon, Heuer and Poettering, PKC 2018, the construction of the key combiner
- [Strongly Secure Authenticated Key Exchange from Factoring, Codes, and Lattices](https://doi.org/10.1007/978-3-642-30057-8_28), Fujioka, Suzuki, Xagawa and Yoneyama, PKC 2012, the generic KEM-based exchange that the authenticated key exchange follows
- [CRYSTALS-Kyber: a CCA-secure module-lattice-based KEM](https://doi.org/10.1109/EuroSP.2018.00032), Bos et al., IEEE EuroS&P 2018 ([ePrint 2017/634](https://eprint.iacr.org/2017/634)), with the instance Kyber.AKE of that exchange
- [The PQXDH Key Agreement Protocol](https://signal.org/docs/specifications/pqxdh/), Signal, revision 3
- [Swipe Left for Identity Theft: An Analysis of User Data Privacy Risks on Location-based Dating Apps](https://people.cs.kuleuven.be/~stijn.volckaert/papers/2024_USENIX_Dating.pdf), Dhondt et al., USENIX Security 2024
- [Location Privacy via Private Proximity Testing](https://crypto.stanford.edu/~dabo/pubs/papers/locpriv.pdf), Narayanan et al., NDSS 2011
- [MaxPace: Speed-Constrained Location Queries](https://www.cse.chalmers.se/~andrei/cns16.pdf), Hallgren, Ochoa and Sabelfeld, IEEE CNS 2016
- Operating system random number generators: [Microsoft BCryptGenRandom](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgenrandom), [Microsoft FIPS 140 for Windows 11](https://learn.microsoft.com/en-us/windows/security/security-foundations/certification/validations/fips-140-windows11), [Apple Platform Security](https://support.apple.com/guide/security/random-number-generation-seca0c73a75b/web), [Apple certifications](https://support.apple.com/guide/certifications/cryptographic-module-validation-status-apc33ea4bd77/web), [Linux getrandom(2)](https://man7.org/linux/man-pages/man2/getrandom.2.html)
- Package registries: [NuGet Signed packages reference](https://learn.microsoft.com/en-us/nuget/reference/signed-packages-reference), [npm Generating provenance statements](https://docs.npmjs.com/generating-provenance-statements), [Maven Central Requirements](https://central.sonatype.org/publish/requirements/)
- Documentation of the Rust crates on docs.rs: [ml-kem](https://docs.rs/ml-kem/latest/ml_kem/), [p384](https://docs.rs/p384/latest/p384/), [bp384](https://docs.rs/bp384/latest/bp384/), [ml-dsa](https://docs.rs/ml-dsa/latest/ml_dsa/), [geoconvert](https://docs.rs/geoconvert/latest/geoconvert/), [zeroize](https://docs.rs/zeroize/latest/zeroize/), [getrandom](https://docs.rs/getrandom/latest/getrandom/)
