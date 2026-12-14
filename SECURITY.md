# Security policy

## Supported versions

Only the latest release gets security fixes, and a fix ships as a new release. Older releases and commits
on `main` without a release get none. Until the first release, fixes land on `main`.

## Reporting a vulnerability

Do not open a public issue or pull request. Report it privately in one of two ways:

- **GitHub:** choose "Report a vulnerability" on the
  [Security tab](https://github.com/LechnerSystems/libproximity/security/advisories/new). The report stays
  private until the advisory is published.
- **E-mail:** write to abuse@lechner-systems.at. To encrypt it, use the OpenPGP key in
  [security-key.asc](security-key.asc). Its fingerprint is
  `711E 01D1 6191 21BA EAB9  F60F D53A 7058 CD7F 9772`.

Please include:

- the affected release or commit,
- the part that is affected: a layer of the core crate, the C ABI, a binding, the release workflow or a
  package,
- steps or code that show the problem, and what an attacker gains,
- whether and when you plan to publish your findings.

## What happens next

- You get an acknowledgement within 7 days.
- Within 30 days you get a first assessment: whether the report is accepted, how severe it is, and the plan
  for a fix.
- The fix and a GitHub security advisory are published together, at the latest 90 days after the report.
  If a fix needs longer, we agree on a date with you first.
- The advisory names you unless you ask not to be named. A CVE is requested through GitHub where it applies.
- There is no bug bounty.

## Scope

In scope is everything this repository builds and publishes:

- the crate `libproximity` with its three layers and the attack test suite,
- the C ABI in `libproximity-ffi`,
- the bindings for .NET, Kotlin, Swift, Node.js and WebAssembly, and the patched code generator in
  `vendor/napi-derive-backend`,
- the release workflow, the release signature and the packages published from this repository.

[WHITEPAPER.md](WHITEPAPER.md) lists known weaknesses in its threat model and in the section "Limitations
and open questions". A report on one of them counts if it shows that the weakness is larger than described
there.

Out of scope:

- applications that use the library, including how they set thresholds, bind pairs to accounts or store
  the server state. A report counts if the documentation of this repository leads to the mistake.
- vulnerabilities in dependencies. Report them to their maintainers, and tell us if libproximity is
  affected.

Test only against your own systems and your own test accounts. This applies to the attack test suite too.
