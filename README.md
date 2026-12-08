# EUDI Wallet ISO/IEC 18013-5 Security library for iOS

:heavy_exclamation_mark: **Important!** Before you proceed, please read
the [EUDI Wallet Reference Implementation project description](https://github.com/eu-digital-identity-wallet/.github/blob/main/profile/reference-implementation.md)

----

# eudi-lib-ios-iso18013-security

[![Swift](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-iso18013-security/actions/workflows/swift.yml/badge.svg)](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-iso18013-security/actions/workflows/swift.yml)
[![Lines of Code](https://sonarcloud.io/api/project_badges/measure?project=eu-digital-identity-wallet_eudi-lib-ios-iso18013-security&metric=ncloc&token=270646d93c527944c1aca89437311971a792d62d)](https://sonarcloud.io/summary/new_code?id=eu-digital-identity-wallet_eudi-lib-ios-iso18013-security)
[![Duplicated Lines (%)](https://sonarcloud.io/api/project_badges/measure?project=eu-digital-identity-wallet_eudi-lib-ios-iso18013-security&metric=duplicated_lines_density&token=270646d93c527944c1aca89437311971a792d62d)](https://sonarcloud.io/summary/new_code?id=eu-digital-identity-wallet_eudi-lib-ios-iso18013-security)
[![Reliability Rating](https://sonarcloud.io/api/project_badges/measure?project=eu-digital-identity-wallet_eudi-lib-ios-iso18013-security&metric=reliability_rating&token=270646d93c527944c1aca89437311971a792d62d)](https://sonarcloud.io/summary/new_code?id=eu-digital-identity-wallet_eudi-lib-ios-iso18013-security)
[![Vulnerabilities](https://sonarcloud.io/api/project_badges/measure?project=eu-digital-identity-wallet_eudi-lib-ios-iso18013-security&metric=vulnerabilities&token=270646d93c527944c1aca89437311971a792d62d)](https://sonarcloud.io/summary/new_code?id=eu-digital-identity-wallet_eudi-lib-ios-iso18013-security)


Implementation of mDoc security according to [ISO/IEC 18013-5](https://www.iso.org/standard/69084.html) standard
(0.9.0)

## Session encryption
Session encryption uses standard ephemeral key ECDH to establish session keys for authenticated symmetric encryption.
The ``SessionEncryption`` struct implements session encryption (for the mDoc currently)
It is initialized from 
1. the session establishment data received from the mdoc reader.
2. the device engagement data generated from the mdoc.
3. the handover data.


```swift
var sessionEncr = SessionEncryption(se: sessionEstablishmentObject, de: deviceEngagementObject, handOver: handOverObject)
let data = try sessionEncr.decrypt(sessionEstablishmentObject.data)!
```

## mdoc authentication
The security objective of mdoc authentication is to prevent cloning of the mdoc and to mitigate man in the middle attacks.
Currently the mdoc side is implemented (generation of device-auth)
Initialized from the session trascript object, the device private key and the reader ephemeral public key 
 
```swift
let mdocAuth = MdocAuthentication(transcript: sessionEncr.transcript, authKeys: authKeys)
let deviceAuth = try mdocAuth.getDeviceAuthForTransfer(docType: "org.iso.18013.5.1.mDL", dauthMethod: bUseDeviceSign ? .deviceSignature : .deviceMac, deviceNameSpaces: nil, unlockData: nil)!
let ourDeviceAuthCBORbytes = deviceAuth.encode(options: CBOROptions())
```

## mdoc reader authentication
The data that the mdoc reader authenticates is the ReaderAuthentication structure
Currently the mdoc side is implemented (verification of reader-auth CBOR data)

`validateReaderAuth` throws `MdocReaderAuthentication.ReaderAuthenticationError` for malformed
certificates or authentication data, unsupported algorithms, and invalid signatures. These errors
must abort authentication under every trust policy; do not convert them to trust warnings.
A returned `(false, reason)` means the signature is valid but the certificate chain is untrusted.
Only this returned trust failure may be treated as a warning. Callers must invoke validation even
when using a warning policy.


```swift
let mdocAuth = MdocReaderAuthentication(transcript: sessionEncr.transcript)
guard let readerAuthRawCBOR = docR.readerAuthRawCBOR else { continue }
let b = try await mdocAuth.validateReaderAuth(readerAuthCBOR: readerAuthRawCBOR, readerAuthX5c: docR.readerCertificates, itemsRequestRawData: docR.itemsRequestRawData!)
```

## ETSI list signer trust

Construct `EtsiTrustSource` with `loteSignerTrustAnchors` containing DER certificates for the permitted LoTE signers or their issuing CAs. The built-in verifier checks the signing certificate's validity, requires an exact signer pin or a certificate path to a configured anchor, and then verifies the JWT signature. This applies to lists returned by a custom `loadLoTE` as well as the built-in downloader.

The signer path is evaluated offline. The `revocationPolicy` on the source applies to the credential and verifier certificate chains evaluated using the loaded lists. A custom `customJwtSignatureVerifier` may supply its own signer trust policy and use an empty anchor array. With the built-in verifier, empty anchors reject every list.

For the EUDI Wallet Reference Implementation list URLs, pass your DER signer trust anchors to `EtsiTrustSource.eudiRef(loteSignerTrustAnchors:)`.

## ETSI status-list trust

On iOS, select the status-signing context for the credential or registration certificate being checked:

| Owner context | Status context |
| --- | --- |
| `.pid` | `.pidStatus` |
| `.mdl` | `.mdlStatus` (EAA status for the mDL use case) |
| `.qeaa` | `.qeaaStatus` |
| `.pubEaa` | `.pubEaaStatus` |
| `.wrprc` | `.wrprcStatus` |

`EtsiContextType.statusContext` returns this mapping. WRPAC and wallet-provider attestation contexts have no document-status mapping. Use the resulting `verificationContext` when constructing a status trust manager.

For static trust sources, `anchorsPerContext` keeps status-signing anchors separate from issuance and WRPAC anchors. Configure the status cases explicitly, or use `rootCertificates` to trust the same anchors in every context. The configured PKIX revocation policy also applies to status certificate chains.

## Dependencies (to other libs)

* ASN1 DER Decoder for X.509 Certificate [ASN1Decoder](https://github.com/filom/ASN1Decoder)
* A Logging API for Swift: [swift-log](https://github.com/apple/swift-log)

## Reference
Detailed documentation is provided [here](https://eu-digital-identity-wallet.github.io/eudi-lib-ios-iso18013-security/documentation/mdocsecurity18013/) 

### License details

Copyright (c) 2026 European Commission

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
