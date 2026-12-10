/*
    Steps to verify a signed verifiable credential in the *DataIntegrityProof*
    representation with cryptosuite "eddsa-2026" or "eddsa-jcs-2026"
    (Ed448 signatures, SHA-512 hash). Run this after Ed448Create.js
    or modify to read in a signed file of your choice. Also checks each
    recomputed intermediate value against the files written by Ed448Create.js.

    Usage: node Ed448Verify.js [rdfc|jcs] [example]
      rdfc|jcs  canonicalization scheme (defaults to rdfc)
      example   "basic" (default) or "employ" (reads from the employ/ subdir)
*/
import { readFile } from 'fs/promises';
import { localLoader } from './documentLoader.js';
import jsonld from 'jsonld';
import canonicalize from 'canonicalize';
import { base58btc } from 'multiformats/bases/base58';
import { ed448 } from '@noble/curves/ed448';
import { sha512 } from '@noble/hashes/sha512';
import { bytesToHex, concatBytes } from '@noble/hashes/utils';

const canonScheme = process.argv[2] ?? 'rdfc';
if (!['rdfc', 'jcs'].includes(canonScheme)) {
  throw new Error(`Unknown canonicalization scheme: ${canonScheme}`);
}
const cryptosuite = canonScheme === 'rdfc' ? 'eddsa-2026' : 'eddsa-jcs-2026';
const subDirs = {basic: '', employ: 'employ/'};
const exampleName = process.argv[3] ?? 'basic';
if (!(exampleName in subDirs)) {
  throw new Error(`Unknown example: ${exampleName}`);
}
const baseDir = `./output/${cryptosuite}/${subDirs[exampleName]}`;
const suffix = canonScheme === 'rdfc' ? 'Ed448RDFC' : 'Ed448JCS';
const PUB_PREFIX = '8324'; // varint of ed448-pub 0x1203

jsonld.documentLoader = localLoader;

async function readOut(name) {
  return (await readFile(new URL(baseDir + name, import.meta.url))).toString();
}
async function check(label, value, fileName) {
  const expected = await readOut(fileName);
  console.log(`${label} matches ${fileName}: ${value === expected}`);
}
async function canon(doc) {
  return canonScheme === 'rdfc' ? await jsonld.canonize(doc) : canonicalize(doc);
}

// Read signed input document from a file or just specify it right here.
const signedDocument = JSON.parse(await readOut(`signed${suffix}.json`));

if (signedDocument.proof.cryptosuite !== cryptosuite) {
  throw new Error(`Unexpected cryptosuite: ${signedDocument.proof.cryptosuite}`);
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
let docHash = sha512(cannon);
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
let proofHash = sha512(proofCanon);
console.log('Hash of canonized proof in hex:');
console.log(bytesToHex(proofHash));
await check('Proof config hash', bytesToHex(proofHash), `proofHash${suffix}.txt`);

// Combine hashes
let combinedHash = concatBytes(proofHash, docHash);
await check('Combined hash', bytesToHex(combinedHash), `combinedHash${suffix}.txt`);

// Get public key
let encodedPbk = signedDocument.proof.verificationMethod.split('#')[1];
let pbk = base58btc.decode(encodedPbk);
if (bytesToHex(pbk.slice(0, 2)) !== PUB_PREFIX || pbk.length !== 59) {
  throw new Error('Verification method is not an Ed448 Multikey');
}
pbk = pbk.slice(2); // First two bytes are multi-format indicator
console.log(`Public Key hex: ${bytesToHex(pbk)}, Length: ${pbk.length}`);

// Verify
let signature = base58btc.decode(signedDocument.proof.proofValue);
console.log(`Signature length: ${signature.length}`);
let result = ed448.verify(signature, combinedHash, pbk);
console.log(`Signature verified: ${result}`);
