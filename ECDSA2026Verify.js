/*
    Steps to verify a signed verifiable credential in the *DataIntegrityProof*
    representation with cryptosuite "ecdsa-2026" (RDFC) or "ecdsa-jcs-2026"
    (JCS). Run this after ECDSA2026Create.js or modify to read in a signed
    file of your choice. Also checks each recomputed intermediate value
    against the files written by ECDSA2026Create.js.

    The verifier determines the curve, and hence the hash, from the Multikey
    header of the verification method: P-384 (0x1201) uses SHA-384 and P-521
    (0x1202) uses SHA-512. Any other key type, including P-256, is rejected.

    Usage: node ECDSA2026Verify.js [rdfc|jcs] [p384|p521] [example]
      rdfc|jcs   canonicalization scheme (defaults to rdfc)
      p384|p521  curve of the output directory to read (defaults to p384)
      example    "basic" (default) or "employ" (reads from the employ/ subdir)
*/
import { readFile } from 'fs/promises';
import { localLoader } from './documentLoader.js';
import jsonld from 'jsonld';
import canonicalize from 'canonicalize';
import { base58btc } from 'multiformats/bases/base58';
import { P384 } from '@noble/curves/p384';
import { P521 } from '@noble/curves/p521';
import { sha384, sha512 } from '@noble/hashes/sha512';
import { bytesToHex, concatBytes } from '@noble/hashes/utils';

const canonScheme = process.argv[2] ?? 'rdfc';
if (!['rdfc', 'jcs'].includes(canonScheme)) {
  throw new Error(`Unknown canonicalization scheme: ${canonScheme}`);
}
const cryptosuite = canonScheme === 'rdfc' ? 'ecdsa-2026' : 'ecdsa-jcs-2026';
const curveName = process.argv[3] ?? 'p384';
if (!['p384', 'p521'].includes(curveName)) {
  throw new Error(`Unknown curve: ${curveName}`);
}
const subDirs = {basic: '', employ: 'employ/'};
const exampleName = process.argv[4] ?? 'basic';
if (!(exampleName in subDirs)) {
  throw new Error(`Unknown example: ${exampleName}`);
}
const baseDir = `./output/${cryptosuite}-${curveName}/${subDirs[exampleName]}`;
const suffix = (canonScheme === 'jcs' ? 'JCS' : '') + 'ECDSA' +
  curveName.toUpperCase();

// Key types accepted by ecdsa-2026 and ecdsa-jcs-2026, by varint-encoded
// Multicodec header.
const keyTypes = {
  '8124': {name: 'P-384', curve: P384, hash: sha384, pubLength: 49},
  '8224': {name: 'P-521', curve: P521, hash: sha512, pubLength: 67}
};

jsonld.documentLoader = localLoader;

async function readOut(name) {
  return (await readFile(new URL(baseDir + name, import.meta.url))).toString();
}
let allMatch = true;
async function check(label, value, fileName) {
  const expected = await readOut(fileName);
  const match = value === expected;
  allMatch &&= match;
  console.log(`${label} matches ${fileName}: ${match}`);
}

// Read signed input document from a file or just specify it right here.
const signedDocument = JSON.parse(await readOut(`signed${suffix}.json`));

if (signedDocument.proof.cryptosuite !== cryptosuite) {
  throw new Error(`Unexpected cryptosuite: ${signedDocument.proof.cryptosuite}`);
}

// Get public key, and from its header the curve and hash
let encodedPbk = signedDocument.proof.verificationMethod.split('#')[1];
let pbk = base58btc.decode(encodedPbk);
const keyType = keyTypes[bytesToHex(pbk.slice(0, 2))];
if (!keyType || pbk.length !== keyType.pubLength + 2) {
  throw new Error(`Verification method is not a P-384 or P-521 Multikey`);
}
pbk = pbk.slice(2); // First two bytes are multi-format indicator
const hash = keyType.hash;
console.log(`Public key curve ${keyType.name}, hex: ${bytesToHex(pbk)}, Length: ${pbk.length}`);

class MessageDigest {
  constructor() {
    this.md = hash.create();
  }
  update(msg) {
    this.md.update(msg);
  }
  digest() {
    return bytesToHex(this.md.digest());
  }
}
const canonOptions = {algorithm: 'URDNA2015', format: 'application/n-quads',
  createMessageDigest: () => new MessageDigest()};
async function canon(doc) {
  return canonScheme === 'rdfc' ? await jsonld.canonize(doc, canonOptions) :
    canonicalize(doc);
}

// Document without proof
let document = Object.assign({}, signedDocument);
delete document.proof;

// Canonize the document
let cannon = await canon(document);
console.log('Canonized unsigned document:');
console.log(cannon);
await check('Canonical document', cannon, `canonDoc${suffix}.txt`);

// Hash canonized document
let docHash = hash(cannon);
console.log('Hash of canonized document in hex:');
console.log(bytesToHex(docHash));
await check('Document hash', bytesToHex(docHash), `docHash${suffix}.txt`);

// Proof options: the proof without proofValue. For RDFC the document's
// @context is added; for JCS the proof already carries it.
let proofConfig = Object.assign({}, signedDocument.proof);
delete proofConfig.proofValue;
if (canonScheme === 'rdfc') {
  proofConfig['@context'] = signedDocument['@context'];
}

// Canonize the proof config
let proofCanon = await canon(proofConfig);
console.log('Proof Configuration Canonized:');
console.log(proofCanon);
await check('Canonical proof config', proofCanon, `proofCanon${suffix}.txt`);

// Hash canonized proof config
let proofHash = hash(proofCanon);
console.log('Hash of canonized proof in hex:');
console.log(bytesToHex(proofHash));
await check('Proof config hash', bytesToHex(proofHash), `proofHash${suffix}.txt`);

// Combine hashes
let combinedHash = concatBytes(proofHash, docHash);
await check('Combined hash', bytesToHex(combinedHash), `combinedHash${suffix}.txt`);

// Verify
let signature = base58btc.decode(signedDocument.proof.proofValue);
console.log(`Signature length: ${signature.length}`);
let result = keyType.curve.verify(signature, hash(combinedHash), pbk);
console.log(`Signature verified: ${result}`);
console.log(`All intermediate values match: ${allMatch}`);
if (!result || !allMatch) {
  process.exitCode = 1;
}
