# Changelog

## Unreleased

### ⚠ BREAKING CHANGES

* The passkey verifiers now check the clientDataJSON `origin` against the relying party's
  `allowedOrigins`, and require the UV (user verified) flag unless built with an explicitly relaxed
  `UserVerificationRequirement`. `WebAuthnAssertionVerifier::verify`,
  `WebAuthnRegistrationVerifier::verify`, `PasskeyAuthenticator::authenticate` and `PasskeyLogin::login`
  take a `RelyingParty` instead of a `string $rpId`, and `RelyingParty` refuses to be built without a
  valid origin. See UPGRADING.md.

### Bug Fixes

* A passkey assertion or registration relayed from another origin, or made without user
  verification, is refused instead of accepted.

### Features

* Own the WebAuthn ceremony vocabulary that apps already import (`RelyingParty`,
  `Contracts\WebAuthnVerifier`, `WebAuthnAssertionResult`, `WebAuthnAuthenticationResponse`,
  and the rest of the registration/authentication value objects and store contracts). These
  types moved here from `milpa/auth-webauthn` so one package is the authority for
  `Milpa\Auth\WebAuthn\*`. The lbuchs adapter and in-memory stores stay in
  `milpa/auth-webauthn` 0.2.

## [0.3.1](https://github.com/getmilpa/auth/compare/v0.12.3...v0.3.1) (2026-12-19)


### ⚠ BREAKING CHANGES

* WebAuthnAssertionVerifier::verify, WebAuthnRegistrationVerifier::verify, PasskeyAuthenticator::authenticate and PasskeyLogin::login take a RelyingParty instead of string $rpId; assertions and registrations without UV or from an unlisted origin are refused; RelyingParty validates its id and origins. See UPGRADING.md.
* Milpa\Auth\Contracts\Policy, Milpa\Auth\PolicyDecision and Milpa\Auth\PolicyEffect are removed. They were the seam for attribute-based rules that ADR 0002 decides this package does NOT have, and across the framework's 37 packages they had zero implementations and zero consumers. Authorization runs through PermissionResolver, PermissionCatalog and PermissionContext. See UPGRADING.md.

### Features

* a recognized passkey mints a session — the two surfaces converge ([#29](https://github.com/getmilpa/auth/issues/29)) ([0cf3aae](https://github.com/getmilpa/auth/commit/0cf3aae8d2646025f72fe3376b0cfd2b5f32a9b5))
* AuthOperationHttpPolicy — deciding whether a caller may run an operation ([f24e7d0](https://github.com/getmilpa/auth/commit/f24e7d0d9d3c621ba665647aa7cb3a5dbaee43f5))
* compose the passkey authentication ceremony safe, around a one-time challenge ([#27](https://github.com/getmilpa/auth/issues/27)) ([2ad338b](https://github.com/getmilpa/auth/commit/2ad338b88edd9bed500ff4a1ae7a1a6de8106adc))
* FileSessionStore — a persistent session ledger for real cross-request logins ([#31](https://github.com/getmilpa/auth/issues/31)) ([cb0a18a](https://github.com/getmilpa/auth/commit/cb0a18a6ccfb07ca9b07c88ff9d8fba286db58ea))
* own the WebAuthn ceremony vocabulary apps already import ([#33](https://github.com/getmilpa/auth/issues/33)) ([5d25f4d](https://github.com/getmilpa/auth/commit/5d25f4d83ebf7e31a94a2b786bff4209498092df))
* release the Policy retirement as the breaking change it is ([#36](https://github.com/getmilpa/auth/issues/36)) ([0546ae7](https://github.com/getmilpa/auth/commit/0546ae7bf43892796d87ac3778d4f44cc02f0944))
* upgrade capability briefing to micro-contract ([#55](https://github.com/getmilpa/auth/issues/55)) ([d28a3f0](https://github.com/getmilpa/auth/commit/d28a3f0ed600ae86c0e11d3774d6211f0f6fac2a))
* verify a WebAuthn assertion — the crypto throat of the passkey path ([#23](https://github.com/getmilpa/auth/issues/23)) ([dcfabe7](https://github.com/getmilpa/auth/commit/dcfabe730ff2e1245e0630083ec8418cb159f4ff))
* verify a WebAuthn registration and extract its credential ([#25](https://github.com/getmilpa/auth/issues/25)) ([21e4827](https://github.com/getmilpa/auth/commit/21e4827125916b3a8edeeeecb865334db43ab2bb))


### Bug Fixes

* a malformed permission key is answered with the form of a key, not with sample keys ([#44](https://github.com/getmilpa/auth/issues/44)) ([718bc1a](https://github.com/getmilpa/auth/commit/718bc1a1c702717a105ca0e417c0a0c135578b97))
* a passkey ceremony is held to its origin and to a verified user ([#41](https://github.com/getmilpa/auth/issues/41)) ([3b15901](https://github.com/getmilpa/auth/commit/3b1590185d562cbc7fe860efcb34e5fd176f631a))
* a simulated authenticator pads its coordinates, and the key that used to fail has a test ([#40](https://github.com/getmilpa/auth/issues/40)) ([aa04268](https://github.com/getmilpa/auth/commit/aa0426847d270baa9e50c1b44e421183dc5b145a))
* **capability:** declara el contrato de cada id que provee ([f3e1aa1](https://github.com/getmilpa/auth/commit/f3e1aa17ad05546ffb0fd91021433f24e57eee9f))
* **composer:** declarar type milpa-capability para que el paquete sea descubrible por lo que es ([05206f7](https://github.com/getmilpa/auth/commit/05206f7165b2ad553050b34cb9f23601f2e404ae))
* **deps:** el pin de milpa/command deja de ser una jaula de un minor ([49400b1](https://github.com/getmilpa/auth/commit/49400b14183d097ea8db2f2535aa903a680284d5))
* **deps:** el rango de milpa/command admite 0.6 ([6bcb61a](https://github.com/getmilpa/auth/commit/6bcb61a836a95b5b07c8faf61f124f5891052e2a))
* **deps:** reach milpa/command ^0.7, where the ceiling grew a fifth dimension ([0d581ba](https://github.com/getmilpa/auth/commit/0d581bab02c5572cd2954f0436f6f99750b2bd89))
* este paquete declara que aporta ([16be2ca](https://github.com/getmilpa/auth/commit/16be2ca68fc417c20fb05e960451ed25c34f7aad))
* **manifest:** disambiguate capability briefing against overlapping family packages ([#59](https://github.com/getmilpa/auth/issues/59)) ([3a339ea](https://github.com/getmilpa/auth/commit/3a339eac03e40c2f8768b508c32973649adae4ad))
* **manifest:** upgrade capability briefing, contracts, and metadata ([#57](https://github.com/getmilpa/auth/issues/57)) ([3cc9fb5](https://github.com/getmilpa/auth/commit/3cc9fb5a8ef05d570968dd8b2743becd459d0a28))
* the capability contract speaks English ([e4e0270](https://github.com/getmilpa/auth/commit/e4e027046d32ab45cd38a518a47d860cd4b6aa87))
* the manifest speaks the language it ships in ([#38](https://github.com/getmilpa/auth/issues/38)) ([e5bab18](https://github.com/getmilpa/auth/commit/e5bab18c46e45f84a9895423d72a67ca93936991))
* the session store keeps a digest of a session id, not the id itself ([#46](https://github.com/getmilpa/auth/issues/46)) ([a19183d](https://github.com/getmilpa/auth/commit/a19183db1c363741a0d926798f63bb741099c961))
* widen milpa/command and milpa/plugin pins to accept the 0.5/0.8 minors ([7888444](https://github.com/getmilpa/auth/commit/788844452fee09cc6d179800a62b60fc4f47ed15))


### Miscellaneous Chores

* release 0.3.0 ([de4049d](https://github.com/getmilpa/auth/commit/de4049d28d7cf7ebbd2dca14129c1d08b74ab9ff))

## [0.12.3](https://github.com/getmilpa/auth/compare/v0.12.2...v0.12.3) (2026-12-19)


### Bug Fixes

* Reject incomplete checks or active workflows when the release guard times out.

## [0.12.2](https://github.com/getmilpa/auth/compare/v0.12.1...v0.12.2) (2026-12-16)


### Bug Fixes

* **manifest:** disambiguate capability briefing against overlapping family packages ([#59](https://github.com/getmilpa/auth/issues/59)) ([3a339ea](https://github.com/getmilpa/auth/commit/3a339eac03e40c2f8768b508c32973649adae4ad))

## [0.12.1](https://github.com/getmilpa/auth/compare/v0.12.0...v0.12.1) (2026-12-16)


### Bug Fixes

* **manifest:** upgrade capability briefing, contracts, and metadata ([#57](https://github.com/getmilpa/auth/issues/57)) ([3cc9fb5](https://github.com/getmilpa/auth/commit/3cc9fb5a8ef05d570968dd8b2743becd459d0a28))

## [0.12.0](https://github.com/getmilpa/auth/compare/v0.11.2...v0.12.0) (2026-12-14)


### Features

* upgrade capability briefing to micro-contract ([#55](https://github.com/getmilpa/auth/issues/55)) ([d28a3f0](https://github.com/getmilpa/auth/commit/d28a3f0ed600ae86c0e11d3774d6211f0f6fac2a))

## [0.11.2](https://github.com/getmilpa/auth/compare/v0.11.1...v0.11.2) (2026-10-13)


### Bug Fixes

* the session store keeps a digest of a session id, not the id itself ([#46](https://github.com/getmilpa/auth/issues/46)) ([a19183d](https://github.com/getmilpa/auth/commit/a19183db1c363741a0d926798f63bb741099c961))

## [0.11.1](https://github.com/getmilpa/auth/compare/v0.11.0...v0.11.1) (2026-10-07)


### Bug Fixes

* a malformed permission key is answered with the form of a key, not with sample keys ([#44](https://github.com/getmilpa/auth/issues/44)) ([718bc1a](https://github.com/getmilpa/auth/commit/718bc1a1c702717a105ca0e417c0a0c135578b97))

## [0.11.0](https://github.com/getmilpa/auth/compare/v0.10.1...v0.11.0) (2026-09-29)


### ⚠ BREAKING CHANGES

* WebAuthnAssertionVerifier::verify, WebAuthnRegistrationVerifier::verify, PasskeyAuthenticator::authenticate and PasskeyLogin::login take a RelyingParty instead of string $rpId; assertions and registrations without UV or from an unlisted origin are refused; RelyingParty validates its id and origins. See UPGRADING.md.

### Bug Fixes

* a passkey ceremony is held to its origin and to a verified user ([#41](https://github.com/getmilpa/auth/issues/41)) ([3b15901](https://github.com/getmilpa/auth/commit/3b1590185d562cbc7fe860efcb34e5fd176f631a))

## [0.10.1](https://github.com/getmilpa/auth/compare/v0.10.0...v0.10.1) (2026-09-10)


### Bug Fixes

* a simulated authenticator pads its coordinates, and the key that used to fail has a test ([#40](https://github.com/getmilpa/auth/issues/40)) ([aa04268](https://github.com/getmilpa/auth/commit/aa0426847d270baa9e50c1b44e421183dc5b145a))
* the manifest speaks the language it ships in ([#38](https://github.com/getmilpa/auth/issues/38)) ([e5bab18](https://github.com/getmilpa/auth/commit/e5bab18c46e45f84a9895423d72a67ca93936991))

## [0.10.0](https://github.com/getmilpa/auth/compare/v0.9.0...v0.10.0) (2026-09-07)


### ⚠ BREAKING CHANGES

* Milpa\Auth\Contracts\Policy, Milpa\Auth\PolicyDecision and Milpa\Auth\PolicyEffect are removed. They were the seam for attribute-based rules that ADR 0002 decides this package does NOT have, and across the framework's 37 packages they had zero implementations and zero consumers. Authorization runs through PermissionResolver, PermissionCatalog and PermissionContext. See UPGRADING.md.

### Features

* release the Policy retirement as the breaking change it is ([#36](https://github.com/getmilpa/auth/issues/36)) ([0546ae7](https://github.com/getmilpa/auth/commit/0546ae7bf43892796d87ac3778d4f44cc02f0944))

## [0.9.0](https://github.com/getmilpa/auth/compare/v0.8.0...v0.9.0) (2026-09-02)


### Features

* own the WebAuthn ceremony vocabulary apps already import ([#33](https://github.com/getmilpa/auth/issues/33)) ([5d25f4d](https://github.com/getmilpa/auth/commit/5d25f4d83ebf7e31a94a2b786bff4209498092df))

## [0.8.0](https://github.com/getmilpa/auth/compare/v0.7.0...v0.8.0) (2026-08-28)


### Features

* FileSessionStore — a persistent session ledger for real cross-request logins ([#31](https://github.com/getmilpa/auth/issues/31)) ([cb0a18a](https://github.com/getmilpa/auth/commit/cb0a18a6ccfb07ca9b07c88ff9d8fba286db58ea))

## [0.7.0](https://github.com/getmilpa/auth/compare/v0.6.0...v0.7.0) (2026-08-28)


### Features

* a recognized passkey mints a session — the two surfaces converge ([#29](https://github.com/getmilpa/auth/issues/29)) ([0cf3aae](https://github.com/getmilpa/auth/commit/0cf3aae8d2646025f72fe3376b0cfd2b5f32a9b5))

## [0.6.0](https://github.com/getmilpa/auth/compare/v0.5.0...v0.6.0) (2026-08-28)


### Features

* compose the passkey authentication ceremony safe, around a one-time challenge ([#27](https://github.com/getmilpa/auth/issues/27)) ([2ad338b](https://github.com/getmilpa/auth/commit/2ad338b88edd9bed500ff4a1ae7a1a6de8106adc))

## [0.5.0](https://github.com/getmilpa/auth/compare/v0.4.0...v0.5.0) (2026-08-28)


### Features

* verify a WebAuthn registration and extract its credential ([#25](https://github.com/getmilpa/auth/issues/25)) ([21e4827](https://github.com/getmilpa/auth/commit/21e4827125916b3a8edeeeecb865334db43ab2bb))

## [0.4.0](https://github.com/getmilpa/auth/compare/v0.3.12...v0.4.0) (2026-08-28)


### Features

* verify a WebAuthn assertion — the crypto throat of the passkey path ([#23](https://github.com/getmilpa/auth/issues/23)) ([dcfabe7](https://github.com/getmilpa/auth/commit/dcfabe730ff2e1245e0630083ec8418cb159f4ff))

## [0.3.10](https://github.com/getmilpa/auth/releases/tag/v0.3.10) (2026-08-12)

Accepts `milpa/command ^0.8`, which ships the descent field — an argument that lowers an operation's ceiling, with its reason carried in the declaration.

Widening only: no behaviour changes here. Capping the atom at `^0.7` is what stopped anything downstream from resolving a version that uses it; greenhouse `evidence/0151` measured eight packages holding that cap.

## [0.3.9](https://github.com/getmilpa/auth/compare/v0.3.8...v0.3.9) (2026-08-09)


### Bug Fixes

* **deps:** reach milpa/command ^0.7, where the ceiling grew a fifth dimension ([0d581ba](https://github.com/getmilpa/auth/commit/0d581bab02c5572cd2954f0436f6f99750b2bd89))

## [0.3.8](https://github.com/getmilpa/auth/compare/v0.3.7...v0.3.8) (2026-08-05)


### Bug Fixes

* **deps:** el rango de milpa/command admite 0.6 ([6bcb61a](https://github.com/getmilpa/auth/commit/6bcb61a836a95b5b07c8faf61f124f5891052e2a))

## [0.3.7](https://github.com/getmilpa/auth/compare/v0.3.6...v0.3.7) (2026-08-04)


### Bug Fixes

* **capability:** declara el contrato de cada id que provee ([f3e1aa1](https://github.com/getmilpa/auth/commit/f3e1aa17ad05546ffb0fd91021433f24e57eee9f))

## [0.3.6](https://github.com/getmilpa/auth/compare/v0.3.5...v0.3.6) (2026-08-04)


### Bug Fixes

* **composer:** declarar type milpa-capability para que el paquete sea descubrible por lo que es ([05206f7](https://github.com/getmilpa/auth/commit/05206f7165b2ad553050b34cb9f23601f2e404ae))

## [0.3.5](https://github.com/getmilpa/auth/compare/v0.3.4...v0.3.5) (2026-08-02)


### Bug Fixes

* widen milpa/command and milpa/plugin pins to accept the 0.5/0.8 minors ([7888444](https://github.com/getmilpa/auth/commit/788844452fee09cc6d179800a62b60fc4f47ed15))

## [0.3.4](https://github.com/getmilpa/auth/compare/v0.3.3...v0.3.4) (2026-08-01)


### Bug Fixes

* the capability contract speaks English ([e4e0270](https://github.com/getmilpa/auth/commit/e4e027046d32ab45cd38a518a47d860cd4b6aa87))

## [0.3.3](https://github.com/getmilpa/auth/compare/v0.3.2...v0.3.3) (2026-08-01)


### Bug Fixes

* este paquete declara que aporta ([16be2ca](https://github.com/getmilpa/auth/commit/16be2ca68fc417c20fb05e960451ed25c34f7aad))

## [0.3.2](https://github.com/getmilpa/auth/compare/v0.3.1...v0.3.2) (2026-08-01)


### Bug Fixes

* **deps:** el pin de milpa/command deja de ser una jaula de un minor ([49400b1](https://github.com/getmilpa/auth/commit/49400b14183d097ea8db2f2535aa903a680284d5))

## [0.3.1](https://github.com/getmilpa/auth/compare/v0.3.0...v0.3.1) (2026-07-31)


### Features

* AuthOperationHttpPolicy — deciding whether a caller may run an operation ([f24e7d0](https://github.com/getmilpa/auth/commit/f24e7d0d9d3c621ba665647aa7cb3a5dbaee43f5))

## [0.3.0](https://github.com/getmilpa/auth/compare/v0.2.0...v0.3.0) (2026-07-28)


### Miscellaneous Chores

* release 0.3.0 ([de4049d](https://github.com/getmilpa/auth/commit/de4049d28d7cf7ebbd2dca14129c1d08b74ab9ff))

## [0.2.0](https://github.com/getmilpa/auth/compare/v0.1.0...v0.2.0) (2026-07-14)


### Features

* permissions matrix (RBAC-lite) + passkey credential-type vocabulary ([344a632](https://github.com/getmilpa/auth/commit/344a63274d32fd9789043bde6348dbb7a8504c67))

## 0.1.0 (2026-07-14)


### Features

* the identity producer — Credential to Actor/AuthContext, PSR-15 middlewares, fail-closed scopes ([79d79bf](https://github.com/getmilpa/auth/commit/79d79bf32796bdffa691f1db0e7cb7a7441c958b))


### Miscellaneous Chores

* seed the version line at 0.1.0 ([53e0d67](https://github.com/getmilpa/auth/commit/53e0d679f1fcb287aa2e5d0bdbc952dfbfa42895))
