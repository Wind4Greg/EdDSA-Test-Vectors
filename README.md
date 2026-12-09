# Test Vector Creation and Validation for Multiple Verifiable Credential Proofs

## EdDSA-2022 Suite Test Vector Creation and Validation

For the EdDSA Cryptosuite v2020 draft there are currently the following 
"Proof Representations" that need test vectors:

1. DataIntegrityProof (type: "DataIntegrityProof", cryptosuite: "eddsa-rdfc-2022")
2. Ed25519Signature2020 (type: "Ed25519Signature2020"), this is "legacy" but well implemented
3. eddsa-jcs-2022 (type: "DataIntegrityProof", cryptosuite: "eddsa-jcs-2022")

We have create corresponding pairs of creation/verification examples to create test vectors
that illustrate the procedures from the draft step by step using only the basic primitives
of: canonicalization, hashing, signatures, and multi-format decoding.

The unsigned document input to all the signing (creation) examples comes from the file
`input//unsigned.json` or can be put in line with the example code. Generated signed
credentials are put in the `output` directory which are then used in the verification
examples.

Note that ECDSA examples/test vectors have been added for P-256 and P-384 cases with RDF and JCS canonicalization. These have crytosuite identifiers of `ecdsa-rdfc-2019` and `ecdsa-jcs-2019`. The different curves are determined for verification purposes by the public key type. For creation purposes we have separate files.

### Example Code

All example code uses `console.log` to produce output and write files to the `output` to generate the intermediate steps to show in test vectors.

1. [DataIntegrityCreate.js](DataIntegrityCreate.js) and [DataIntegrityVerify.js](DataIntegrityVerify.js) for the type: "DataIntegrityProof", cryptosuite: "eddsa-2022" case.
2. [EdSig2020Create.js](EdSig2020Create.js) and [EdSig2020Verify.js](EdSig2020Verify.js) for the type: "Ed25519Signature2020" case.
3. [JCSDataIntegrityCreate.js](JCSDataIntegrityCreate.js) and [JCSDataIntegrityVerify.js](JCSDataIntegrityVerify.js) for the type: "DataIntegrityProof", cryptosuite: "json-eddsa-2022".

### CHAPI Playground Verification

As of 2023-02-28 we downloaded a mock citizenship credential from the [CHAPI Playground](https://playground.chapi.io/issuer) this is stored in the file: `input/citizenship-v1.js`. By modifying two lines of the [EdSig2020Verify.js](EdSig2020Verify.js) example (comment out one line, uncomment another) you can use this as input for step by step Verifiable Credential Verification under the "Ed25519Signature2020" case. Yes, this verifies!. However, this credential is too long to be used as a test vector for the draft.

## EdDSA-2026 (Ed448) Suite Test Vector Creation and Validation

The `eddsa-rdfc-2026` and `eddsa-jcs-2026` cryptosuites use Ed448 (RFC 8032, Pure EdDSA with an empty context) with SHA-512 as the hash function. Raw keys are 57 bytes, signatures are 114 bytes, and the combined hash that gets signed is 128 bytes.

1. [Ed448KeyGen.js](Ed448KeyGen.js) generates Ed448 Multikey pairs (`ed448-pub` 0x1203, `ed448-priv` 0x1311) into `output/ed448-keypairs/`. The key pair used for the test vectors is fixed in `input/ed448KeyPair.json`.
2. [Ed448Create.js](Ed448Create.js) and [Ed448Verify.js](Ed448Verify.js) take the canonicalization scheme as an argument: `node Ed448Create.js rdfc` or `node Ed448Create.js jcs`. Output goes to `output/eddsa-rdfc-2026/` or `output/eddsa-jcs-2026/`. The verify script also checks each recomputed intermediate value against the files the create script wrote. An optional second argument selects the input example: `basic` (default, `input/unsigned.json`) or `employ` (`input/employmentAuth.json`, output to an `employ/` subdirectory), e.g., `node Ed448Create.js rdfc employ`.

## ECDSA-2019 Suite Test Vector Creation and Validation

Work in progress as draft progresses.

### Code for Test Vector Generation/Validation

All example code uses `console.log` to produce output and write files to the `output` to generate the intermediate steps to show in test vectors.

1. [ECDSAP256Create.js](ECDSAP256Create.js) and [ECDSAP256Verify.js.js](ECDSAP256Verify.js.js) for the type: "DataIntegrityProof", cryptosuite: "ecdsa-secp256r1-2019" case.
2. [ECDSAP384Create.js](ECDSAP384Create.js) and [ECDSAP384Verify.js.js](ECDSAP384Verify.js.js) for the type: "DataIntegrityProof", cryptosuite: "ecdsa-secp384r1-2019" case.

## ECDSA-2026 Suite Test Vector Creation and Validation

The `ecdsa-2026` (RDFC) and `ecdsa-jcs-2026` (JCS) cryptosuites support only P-384 with SHA-384 and P-521 with SHA-512. The hash is used for the document and proof configuration hashes, for the ECDSA message digest, and, for `ecdsa-2026`, as the RDFC-1.0 hash algorithm. Signatures are deterministic (RFC 6979) and in the IEEE P1363 (r || s) format: 96 bytes for P-384 and 132 bytes for P-521.

1. The key pairs are fixed in `input/p384KeyPair.json` (the same P-384 key as the `ecdsa-*-2019` vectors) and `input/p521KeyPair.json`. The P-521 Multikey headers are `0x8224` (`p521-pub` 0x1202) and `0x8826` (`p521-priv` 0x1308).
2. [ECDSA2026Create.js](ECDSA2026Create.js) and [ECDSA2026Verify.js](ECDSA2026Verify.js) take the canonicalization scheme, curve, and input example as arguments: `node ECDSA2026Create.js [rdfc|jcs] [p384|p521] [basic|employ]`, e.g., `node ECDSA2026Create.js rdfc p521 employ`. Output goes to `output/<cryptosuite>-<curve>/`, e.g., `output/ecdsa-2026-p521/`, with the `employ` example in an `employ/` subdirectory. The verify script determines the curve and hash from the verification method's Multikey header, rejects any key other than P-384 or P-521, and checks each recomputed intermediate value against the files the create script wrote.

## Libraries Used

See the `package.json` file for the most up to date list. Currently we use `@noble/ed25519` for signatures, 
`@noble/hashes` for hashes, `canonicalize` for JSON Canonicalization Scheme (JCS), `jsonld` for JSON-LD based canonicalization, `multiformats` for multi-format decoding, and `varint` to help with multicodec encoding. More information on each of these packages can be obtained via [NPM](https://www.npmjs.com/).

No higher level signing libraries were used since our aim is to generate vendor independent test vectors for the specification.

## JSON-LD Usage

For the examples that utilize JSON-LD we have set up a "local document loader" and  local *contexts* so this code does not need to request resources from the net.

## How to Use

All examples are based on JavaScript and Node.js with package management via NPM. I have tried to limit the tools and techniques used to what I used to cover in a first course on [Web Programming](https://www.grotto-networking.com/WebsiteDevelopment/WebDev.html). This code is suitable for generating test vectors and understanding the procedures in the draft specification and not intended for any other purpose.


