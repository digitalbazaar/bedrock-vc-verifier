# bedrock-vc-verifier ChangeLog

## 24.5.0 - 2026-mm-dd

### Added
- Add `options.returnCredential` to `POST /credentials/verify` in `vcalm-v1`.
  When `true`, the response includes `credential` in the form it was verified
  in: for an envelope that verifies, such as a VC-JWT or VCB, the decoded
  credential; otherwise the credential as sent. When `false`, `credential` is
  omitted. When not provided, the response is unchanged: it includes
  `credential` only if verification produced one.
- Add `options.returnMediaType` to `POST /credentials/verify` and
  `POST /presentations/verify`, and `verifyOptions.returnMediaType` as a
  verifier instance default. In `vcalm-v1`, when `returnCredential` or
  `returnPresentation` is `true` and verification passed, the returned payload
  is converted to this media type by a registered mapping. A payload that no
  mapping applies to is returned unchanged. If there is no mapping for the
  media type or the mapping fails, the payload is returned unchanged with a
  `problemDetails` entry; a mapping error's message is included only if the
  error is marked public. Mappings are registered with the exported
  `registerReturnMapping`; matchers see `application/vc` or `application/vp`
  for a payload that is not enveloped. An instance
  `verifyOptions.returnMediaType` must have a registered mapping, so an
  instance whose mapping is no longer registered can't be updated until the
  media type is changed or removed.
- Add a return mapping from a verified mdoc mDL to an unsigned vDL. With
  `returnMediaType` `application/vc`, a credential is returned as a vDL; with
  `application/vp`, a presentation is returned holding one. Dates the mdoc
  holds without a time are given as midnight UTC (`YYYY-MM-DDT00:00:00Z`), as
  the vDL context types them as `xsd:dateTime`. Values with no JSON form are
  converted or left out. See the README for the full mapping.

## 24.4.2 - 2026-12-04

### Fixed
- Include credential results in `verified` for VC-JWT enveloped
  presentations that carry a presentation `proof`.

## 24.4.1 - 2026-11-30

### Fixed
- Fail `POST /presentations/verify` unless every proof on the presentation
  verifies. Previously, a presentation with more than one proof was reported
  as verified when any one proof verified. The failure is reported like any
  other verification error: `verified` and `presentationResult.verified` are
  `false`, and `error` is a `VerificationError`.
- Verify the proofs on a presentation even when `checks` omits `"proof"`.
  Without the `"proof"` check, a presentation may still be unsigned, but any
  proofs it carries must now all verify. Previously, they were not checked.

## 24.4.0 - 2026-11-18

### Added
- Add `options.responseFormat` to `POST /credentials/verify` and
  `POST /presentations/verify`. `vcalm-v0` (the default) returns the existing
  response. `vcalm-v1` returns the VCALM `VerifyCredentialResponse` or
  `VerifyPresentationResponse`, with `results` keyed by credential property
  and errors in `problemDetails` (RFC 9457 `type`, `title` and `detail`).
  Other values return a 400 error.
- Add `options.returnPresentation` for presentation verification in
  `vcalm-v1`. When `true`, the response includes `verifiablePresentation`.
  For a JWT envelope, this is the decoded presentation, including `holder`.

## 24.3.2 - 2026-10-27

### Fixed
- Ensure extra VC proof check is performed when validity period check fails
  even if a VP proof check is not required.

## 24.3.1 - 2026-10-16

### Fixed
- Support verification of mdoc mDLs expressed using the media type
  `application/mdoc` as enveloped VCs not just enveloped VPs.
- Allow single value `type` fields for VCs and VPs.

## 24.3.0 - 2026-08-29

### Added
- Support verification of mdoc mDLs expressed using the media type
  `application/mdoc` and various options named `mdoc` instead of
  `mdl`. Use of the `application/mdl` and options named `mdl` are
  now deprecated in favor of their `mdoc` variants.

## 24.2.1 - 2026-08-06

### Fixed
- Make mdoc mDL doc type and namespace consistent.

## 24.2.0 - 2026-08-04

### Added
- Enable verification of am mdoc mDL device response expressed as
  an enveloped verifiable credential containing an mDL vp-token.

### Fixed
- Accept a doc type on mdoc mDLs as either `org.iso.18013.5.1` or
  `org.iso.18013.5.1.mDL` to increase interop with mdoc mDL libraries.

## 24.1.1 - 2026-07-30

### Fixed
- Report any `proof` results for v2 VCs when `checks.proof` is set, even if a
  validity period check also failed.

## 24.1.0 - 2026-05-10

### Changed
- Use configuration system to set body parser limits for specific routes
  instead of change the default body parser configuration.

## 24.0.0 - 2026-05-10

### Changed
- Update dependencies.
  - `serialize-error@13`.
- Update all minor dependencies.
- Update all dev dependencies.
  - `@digitalbazaar/eslint-config@8`.
  - `eslint@9`.
- Update all test dependencies.
- **NOTE**: Update supported platforms.
  - Test on Node.js >=20.
  - Update `engines.node` to `>=20`.
  - Update README requirements section.

### Removed
- **BREAKING**: Remove support for old, non-standard cryptosuites.
  - `Ed25519Signature2018`: Migrate to `Ed25519Signature2020`.
  - `ecdsa-2019`: Migrate to `ecdsa-rdfc-2019`.
  - `eddsa-2022`: Migrate to `eddsa-rdfc-2022`.

## 23.6.1 - 2026-04-08

### Fixed
- Fix `verifyOptions` JSON schema (use `anyOf` instead of `oneOf` for required
  properties.

## 23.6.0 - 2026-03-11

### Added
- Support verifying mDLs submitted w/DC API (ISO 18013-7 Annex C and D).

## 23.5.1 - 2025-12-11

### Fixed
- Handle case where a `TerseBitstringStatusEntry` expands to two non-existent
  `BitstringStatusListEntry` values, i.e., neither revocation nor suspension
  list have been published (yet) for the given VC, such that the credential
  status value is considered `false` for both status purposes. This fix only
  sets `verified: true` without returning the expanded entries with associated
  `false` status values; a future fix might also return those `false` values
  for better consistency.

## 23.5.0 - 2025-12-09

### Added
- Expose credential status check error message.

## 23.4.0 - 2025-11-20

### Added
- Add automatic zcap-refresh feature.
- Export `verifierService` symbol for programmatic access to verifier service
  instance.

## 23.3.1 - 2025-11-16

### Fixed
- Do not call `end()` on an HTTP response after sending the body.

## 23.3.0 - 2025-09-26

### Added
- Add support for verifing `TerseBitstringStatusListEntry` credential
  statuses.

## 23.2.0 - 2025-08-29

### Added
- Add support for verifying mDL presentations as enveloped verifiable
  presentations. Current support is limited to Mdoc mDL presentations that
  consist of a device response that is built using a session transcript that
  follows ISO 18013-7. The `mdocGeneratedNonce` and `clientId` for this
  session transcript must be provided via presentation verification options
  passed to `/presentations/verify`. The `mdocGeneratedNonce` option value
  must be `base64url-no-pad` encoded and it will be decoded prior to being
  added to the session transcript for verification. The other session
  transcript options will be auto-populated using the usual presentation
  verification options of `challenge` (for the `verifierGeneratedNonce`) and
  `domain` (for the `responseUri`). An `EnvelopedVerifiablePresentation`
  that expresses an mDL presentation in this format is expected to use
  a data URL for its identifier that includes the media type
  `application/mdl-vp-token` with content that is the `base64url-no-pad`
  `vp_token` value as specified in ISO 18013-7. The verified presentation
  will be returned as a VC 2.0 `VerifiablePresentation`, containing an
  `EnvelopedVerifiableCredential` that uses a data URL for its identifier
  that includes the media type `application/mdl`, using the `base64`
  media type parameter to express that the content is the resulting mdoc mDL
  that has been `base64`-encoded. A future version may provide an option
  to pass an mDL presentation (device response) as an
  `EnvelopedVerifiableCredential` to either `/credentials/verify` or as
  a VC inside of a `VerifiablePresentation` that might contain other VCs,
  and an option to receive the verified presentation with a mapping of
  an mdoc mDL to a VC (with an appropriate `@context` for the various
  mdoc mDL fields expressed therein).

## 23.1.0 - 2025-07-23

### Added
- Add verify enveloped presentation to vcb module.

## 23.0.0 - 2025-04-28

### Changed
- **BREAKING**: Set default verifier instance `verifyOptions` to not allow the
  built-in document loader to load remote URLs (e.g., contexts) by default,
  unless they are in an allow list (e.g., used for loading the specific status
  list credential that is being checked in a given operation). Existing
  instances will not be affected, but new instances will automatically use
  these defaults unless other options are manually specified.

## 22.3.0 - 2025-04-24

### Added
- Use `@digitalbazaar/cborld@8`. This adds support for decoding payloads
  that use the CBOR-LD 1.0 tag `0xcb1d` (`51997`).
- Use `@digitalbazaar/vpqr@6.0`. This adds support for decoding QR codes
  that use the CBOR-LD 1.0 tag `0xcb1d` (`51997`).

## 22.2.1 - 2025-04-22

### Fixed
- Ensure a credential verification error is returned if one is available,
  including if an unprotected presentation was used.

## 22.2.0 - 2025-04-14

### Added
- Include `credential` in DI results to match enveloped VC results.

## 22.1.2 - 2025-04-14

### Fixed
- Fix processing of unprotected VPs that contain enveloped verifiable
  credentials.

## 22.1.1 - 2025-04-14

### Fixed
- Fix processing of base64-encoded `qr_code` VCBs.

## 22.1.0 - 2025-04-10

### Added
- Add support for `ecdsa-xi-2023` cryptosuite.
- Add support for verifying VCBs:
  - VCB must be expressed as an `EnvelopedVerifiableCredential`.
  - Vanilla QR VCBs can be verified; no support yet for QR VCBs with extra
    information.
  - PDF417 VCBs that include an AAMVA DL or ID card can be verified,
    including with extra information.
    - Only PDF417s issued using either the test vector/invalid issuer
      identifier number `000000` or the by the US state of CA `636014`.

## 22.0.0 - 2025-03-18

### Changed
- Update dependencies.
  - `@digitalbazaar/data-integrity@2.5.0`.
  - `@digitalbazaar/ecdsa-multikey@1.8.0`.
  - `@digitalbazaar/ecdsa-rdfc-2019-cryptosuite@1.2.0`.
  - `@digitalbazaar/ed25519-multikey@1.3.1`.
  - `@digitalbazaar/ed25519-signature-2018@4.1.0`.
  - `@digitalbazaar/eddsa-rdfc-2022-cryptosuite@1.2.0`.
  - `@digitalbazaar/vc@7.1.2`.
  - `@digitalbazaar/vc-bitstring-status-list@2.0.1`.
  - `@digitalbazaar/vc-status-list@8.0.1`.
  - `body-parser@1.20.3`.
  - `jose@6.0.10`.
  - `serialize-error@12.0.0`.
- Update peer dependencies.
  - `@bedrock/core@6.3.0`.
  - `@bedrock/credentials-context@5.0.3`.
  - `@bedrock/did-io@10.4.0`.
  - `@bedrock/jsonld-document-loader@5.2.0`.
  - **BREAKING**: `@bedrock/mongodb@11`.
    - Use MongoDB driver 6.x and update error names and details.
    - See changelog for details.
  - **BREAKING**: `@bedrock/service-agent@10`.
    - Updated for `@bedrock/mongodb@11`.
  - **BREAKING**: `@bedrock/service-context-store@13`.
    - Updated for `@bedrock/mongodb@11`.
  - **BREAKING**: `@bedrock/service-core@11`.
    - Updated for `@bedrock/mongodb@11`.
  - `@bedrock/validation@7.1.1`.
- Update dev dependencies.
- Update test dependencies.

## 21.2.3 - 2025-03-04

### Fixed
- Do not pass `writeOptions` in database calls.
- Pass `includeResultMetadata: true` to `findOneAndUpdate` to ensure meta data
  is always returned.

## 21.2.2 - 2025-03-04

### Fixed
- Remove unused `background` option from mongodb index creation.

## 21.2.1 - 2025-03-03

### Fixed
- Return passed `record` instead of resulting record from mongodb calls to
  enable using newer mongodb driver.

## 21.2.0 - 2024-11-08

### Added
- Add support for verifying vcs with `ecdsa-jcs-2019` and `eddsa-jcs-2022`
  signatures.

## 21.1.0 - 2024-11-07

### Added
- Support checking `BitstringStatusList` credential status checks.

## 21.0.3 - 2024-08-26

### Fixed
- Use latest cryptosuite dependencies to get bug fixes.

## 21.0.2 - 2024-08-26

### Fixed
- Use `@digitalbazaar/ecdsa-rdfc-2019@1.1.1` to get P-384 proof fix.

## 21.0.1 - 2024-08-24

### Fixed
- Throw better error if JWT verification method cannot be retrieved
  from `kid` URL.
- Improve verification method controller check error.

## 21.0.0 - 2024-08-19

### Changed
- **BREAKING**: Use `@digitalbazaar/bbs-2023-cryptosuite@2` to get
  interoperability with the latest IETF BBS draft 6. Previous BBS proofs are
  no longer compatible and should be considered obsolete.

## 20.1.2 - 2024-08-08

### Fixed
- Fix in-place modification (creates a clone instead) of VC/VP properties
  when decoding VC-JWTs.

## 20.1.1 - 2024-08-08

### Fixed
- Ensure a DI-protected VP that contains at least one enveloped VC can be
  verified.

## 20.1.0 - 2024-08-07

### Added
- Add feature to verify VC-JWT-enveloped credentials and presentations. These
  credentials and presentations must be sent using an VC 2.x
  `EnvelopedVerifiableCredential` or `EnvelopedVerifiablePresentation` to the
  appropriate VC API endpoint. For presentations, any VCs inside the
  presentation can be provided using `EnvelopedVerifiableCredential` or, if a
  the `EnvelopedVerifiablePresentation` envelopes a 1.1 VP, the VCs can
  be expressed directly as strings to allow for interoperability with
  VC-JWT 1.1.

## 20.0.0 - 2024-08-02

### Added
- Add support for using a configured external DID resolver.
- Add support for `did:web` DIDs via `@bedrock/did-io@10.3`.
- Add support for `documentLoader` options when configuring a
  verifier instance, with an option for disabling remote context loading.

### Changed
- **BREAKING**: Update peer dependencies.
  - `@bedrock/core@6.1.3`
  - `@bedrock/credentials-context@5.0.2`
  - `@bedrock/data-integrity-context@4.0.3`
  - `@bedrock/did-context@6.0.0`
  - `@bedrock/express@8.3.1`
  - `@bedrock/https-agent@4.1.0`
  - `@bedrock/jsonld-document-loader@5.1.0`
  - `@bedrock/mongodb@10.2.0`
  - `@bedrock/multikey-context@3.0.0`
  - `@bedrock/security-context@9.0.0`
  - `@bedrock/service-agent@9.0.2`
  - `@bedrock/service-context-store@12.0.0`
  - `@bedrock/service-core@10.0.0`
  - `@bedrock/validation@7.1.0`
  - `@bedrock/vc-revocation-list-context@5.0.0`
  - `@bedrock/vc-status-list-context@6.0.2`
  - `@bedrock/veres-one-context@16.0.0`
- Update to `@digitalbazaar/vc@7`.
  - Adds VC 2.0 support.
- Update minor, test, and dev dependencies.

## 19.1.0 - 2024-01-25

### Changed
- Use `@bedrock/did-io@10.2` to enable resolution of BBS-based `did:key` DIDs.

## 19.0.0 - 2023-11-14

### Added
- Add support for verifying vcs with `ecdsa-sd-2023`, `ecdsa-rdfc-2019` and
  `eddsa-rdfc-2022` signatures.
- Add missing peer dep `@bedrock/app-identity` v4.0.

### Changed
- **BREAKING**: Update `@bedrock/data-integrity-context` peer dep to v3.0 that
  uses `@digitalbazaar/data-integrity@2.0`.
- Use `@digitalbazaar/data-integrity@2.0`. Adds `legacyContext` flag to allow
  use of legacy context and updates default context URL to
  `https://w3id.org/security/data-integrity/v2`.

## 18.1.0 - 2023-11-06

### Added
- Add support for verifying signatures that use the `ECDSA P-384` key type.

## 18.0.0 - 2023-09-21

### Changed
- Use `@digitalbazaar/vc@6`.
- **BREAKING**: Update peer deps:
  - Use `@bedrock/credentials-context@4`. This version requires Node.js 18+.
  - Use `@bedrock/data-integrity-context@2`. This version requires Node.js 18+.
  - Use `@bedrock/did-context@5`. This version requires Node.js 18+.
  - Use `@bedrock/jsonld-document-loader@4`. This version requires Node.js 18+.
  - Use `@bedrock/multikey-context@2`. This version requires Node.js 18+.
  - Use `@bedrock/security-context@8`. This version requires Node.js 18+.
  - Use `@bedrock/service-agent@8`. This version requires Node.js 18+.
  - Use `@bedrock/service-context-store@11`. This version requires Node.js 18+.
  - Use `@bedrock/service-core@9`. This version requires Node.js 18+.
  - Use `@bedrock/vc-revocation-list-context@4`. This version requires
    Node.js 18+.
  - Use `@bedrock/vc-status-list-context@5`. This version requires Node.js 18+.
  - Use `@bedrock/veres-one-context@15`. This version requires Node.js 18+.
- Update test deps.

## 17.0.0 - 2023-08-16

### Changed
- **BREAKING**: Drop support for Node.js 16.

## 16.0.1 - 2023-04-18

### Fixed
- Fixed mismatched/incompatible peerdeps. Updated to:
  - Update `@bedrock/service-agent` to v7.0.
  - Update `@bedrock/service-context-store` to v10.0.
  - Update `@bedrock/service-core` to v8.0.

## 16.0.0 - 2023-04-14

### Added
- Add `ecdsa-2019` to supported suites.

### Changed
- **BREAKING**: Update peerdep `@bedrock/did-io` to v10.0.

## 15.0.0 - 2023-01-08

### Changed
- **BREAKING**: Use little-endian bit order for all bitstrings with revocation
  and status lists. This change is incompatible with previous deployments.

## 14.1.0 - 2022-12-17

### Added
- Ensure verification errors, such as expired credential errors, are
  serializable.

## 14.0.0 - 2022-11-03

### Changed
- **BREAKING**: Only check challenge reuse (using verifier-based challenge
  management) when `challenge` is set in `checks`.

## 13.0.1 - 2022-10-25

### Fixed
- Update `@digitalbazaar/ed25519-signature-*` and `@digitalbazaar/vc*`
  dependencies.

## 13.0.0 - 2022-10-23

### Changed
- **BREAKING**: Update peer deps:
  - `@bedrock/service-context-store@9`
  - `@bedrock/service-core@7`.
- **BREAKING**: See `@bedrock/service-core@7` for important config changes
  and new peer dependency `@bedrock/oauth2-verifier@1`.

## 12.3.0 - 2022-10-10

### Changed
- Allow json `req.body` to be more than just objects or arrays.

## 12.2.0 - 2022-09-21

### Added
- Add support for eddsa-2022 cryptosuite.
- Add support for DataIntegrityProof.

## 12.1.0 - 2022-07-17

### Added
- Add support for oauth2-authorized verifier instances.

## 12.0.0 - 2022-06-30

### Changed
- **BREAKING**: Require Node.js >=16.
- **BREAKING**: Update dependenices.
  - `@digitalbazaar/vc@4`: `expirationDate` now checked.
- **BREAKING**: Update peer dependencies.
  - `@bedrock/did-io@9`
  - `@bedrock/service-agent@6`
  - `@bedrock/service-context-store@8`
  - `@bedrock/service-core@6`
- Use `package.json` `files` field.
- Lint module.

## 11.0.0 - 2022-06-05

### Changed
- **BREAKING** Use `@digitalbazaar/vc-status-list` v4.0.  If `statusPurpose`
  in credential does not match the `statusPurpose` of status list credential,
  an error will be thrown.

## 10.0.0 - 2022-05-17

### Changed
- **BREAKING**: Use `@bedrock-service-context-store@7` to cause migration of
  old EDV context documents to the new EDV attribute version.

## 9.0.0 - 2022-05-05

### Changed
- **BREAKING**: Update peer deps:
  - `@bedrock/service-agent@5`
  - `@bedrock/service-context-store@6`.
- **BREAKING**: The updated peer dependencies use a new EDV client with a
  new blind attribute version. This version is incompatible with previous
  versions and a manual migration must be performed to update all
  EDV documents to use the new blind attribute version -- or a new
  deployment is required.

## 8.0.0 - 2022-04-29

### Changed
- **BREAKING**: Update peer deps:
  - `@bedrock/core@6`
  - `@bedrock/credentials-context@3`
  - `@bedrock/did-context@4`
  - `@bedrock/did-io@8`
  - `@bedrock/express@8`
  - `@bedrock/https-agent@4`
  - `@bedrock/jsonld-document-loader@3`
  - `@bedrock/mongodb@10`
  - `@bedrock/security-context@7`
  - `@bedrock/service-agent@4`
  - `@bedrock/service-context-store@5`
  - `@bedrock/service-core@5`
  - `@bedrock/validation@7`
  - `@bedrock/vc-status-list-context@3`
  - `@bedrock/vc-revocation-list-context@3`
  - `@bedrock/veres-one-context@14`.

## 7.0.0 - 2022-04-23

### Changed
- **BREAKING**: Update `@digitalbazaar/vc-status-list` and
  `@bedrock/vc-status-list-context` to v3.0.

## 6.0.0 - 2022-04-06

### Changed
- **BREAKING**: Rename package to `@bedrock/vc-verifier`.
- **BREAKING**: Convert to module (ESM).
- **BREAKING**: Remove default export.
- **BREAKING**: Require node 14.x.

## 5.2.0 - 2022-03-14

### Added
- Add missing dependencies `@digitalbazaar/webkms-client@10.0` and
  `@digitalbazaar/edv-client@13.0` in test.
- Add coverage action in github workflows.

### Removed
- Remove unused dependency `crypto-ld@6.0`.
- Remove unused dependencies `veres-one-context`, `did-veres-one`, `crypto-ld`,
  `did-context` and `bedrock-views` from test.

## 5.1.0 - 2022-03-12

### Changed
- Update dependencies:
  - `@digitalbazaar/vc-status-list@2.1`.

## 5.0.0 - 2022-03-11

### Changed
- **BREAKING**: Update peer dependencies:
  - `bedrock-service-core@3`
  - `bedrock-service-context-store@3`
  - `bedrock-did-io@6.1`.

## 4.0.0 - 2022-03-01

### Changed
- **BREAKING**: Move zcap revocations to `/zcaps/revocations` to better
  future proof.
- **BREAKING**: Require `bedrock-service-core@2`, `bedrock-service-agent@2`,
  and `bedrock-service-context-store@2` peer dependencies.

## 3.1.0 - 2022-02-23

### Added
- Add default (dev mode) `app-identity` entry for `vc-verifier` service.

## 3.0.1 - 2022-02-21

### Changed
- Use `@digitalbazaar/vc-status-list-context` and updated bedrock-vc-status-list-context.
  These dependencies have no changes other than moved package locations.

## 3.0.0 - 2022-02-20

### Changed
- **BREAKING**: Complete refactor to run on top of `bedrock-service*` modules. While
  this version has similar functionality, its APIs and implementation are a clean
  break from previous versions.

## 2.3.0 - 2022-02-15

### Changed
- Refactor documentLoader.

## 2.2.0 - 2022-02-09

### Added
- Add support for "StatusList2021Credential" status checks using
  `vc-status-list@1.0`
- Add tests.

## 2.1.0 - 2021-09-14

### Added
- Add support for unsigned VPs.

## 2.0.2 - 2021-08-23

### Changed
- Update deps to fix multicodec bugs and set `verificationSuite` for `v1` to
  `Ed25519VerificationKey2020` in config.

## 2.0.1 - 2021-05-28

### Fixed
- Fix bedrock peer dependencies.

## 2.0.0 - 2021-05-28

### Changed
- **BREAKING**: Remove `axios` and use `@digitalbazaar/http-client@1.1.0`.
  Errors surfaced from `http-client` do not have the same signature as `axios`.
- **BREAKING**: Remove `cfg.ledgerHostname` and `cfg.mode` from `config.js`.
- **BREAKING**: Use [vc-revocation-list@3](https://github.com/digitalbazaar/vc-revocation-list/blob/main/CHANGELOG.md).
  Revocation list credentials must have the same issuer value as the credential
  to be revoked.
- **BREAKING**: Use [bedrock-did-io@3.0](https://github.com/digitalbazaar/bedrock-did-io/blob/main/CHANGELOG.md).
- Replace `vc-js` with `@digitalbazaar/vc`.
- Update to support ed25519 2020 signature suite.
- Update peerDeps and testDeps.

## 1.2.0 - 2021-03-03

### Fixed

- Only verify based on `options.checks`.

## 1.1.0 - 2020-05-18

### Added

- Implement W3C CCG VC Verification HTTP API.

## 1.0.0 - 2020-02-27

### Added
  - API endpoint /vc/verify which can verify a presentation.
  - Mock API endpoint /verifiers/:verifierId/verifications/:referenceId
  - Positive tests for both endpoints.
  - Utils to serialize errors in verification reports.
