/*
    Steps to create a signed verifiable credential in the *DataIntegrityProof*
    representation with cryptosuite "ecdsa-2026" (RDFC) or "ecdsa-jcs-2026"
    (JCS). These cryptosuites support only:
      P-384 with SHA-384, and
      P-521 with SHA-512.
    The hash is used for the document and proof configuration hashes, for the
    ECDSA message digest, and (for RDFC) as the RDFC-1.0 hash algorithm.

    Usage: node ECDSA2026Create.js [rdfc|jcs] [p384|p521] [example]
      rdfc|jcs   canonicalization scheme (defaults to rdfc)
      p384|p521  curve (defaults to p384)
      example    input example: "basic" (default, input/unsigned.json) or
                 "employ" (input/employmentAuth.json, output in employ/ subdir)
*/

import { mkdir, readFile, writeFile } from 'fs/promises';
import jsonld from 'jsonld';
import canonicalize from 'canonicalize';
import { localLoader } from './documentLoader.js';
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

// Curve parameters. Multicodec prefixes are varint encoded:
// p384-pub 0x1201, p384-priv 0x1307, p521-pub 0x1202, p521-priv 0x1308.
const curves = {
  p384: {name: 'P-384', curve: P384, hash: sha384, hashName: 'SHA-384',
    pubPrefix: '8124', privPrefix: '8726', pubLength: 49, privLength: 48,
    sigLength: 96, keyPairFile: './input/p384KeyPair.json'},
  p521: {name: 'P-521', curve: P521, hash: sha512, hashName: 'SHA-512',
    pubPrefix: '8224', privPrefix: '8826', pubLength: 67, privLength: 66,
    sigLength: 132, keyPairFile: './input/p521KeyPair.json'}
};
const curveName = process.argv[3] ?? 'p384';
const params = curves[curveName];
if (!params) {
  throw new Error(`Unknown curve: ${curveName}`);
}
const hash = params.hash;

// Input examples: input file and output subdirectory for each.
const examples = {
  basic: {inputFile: './input/unsigned.json', subDir: ''},
  employ: {inputFile: './input/employmentAuth.json', subDir: 'employ/'}
};
const exampleName = process.argv[4] ?? 'basic';
const example = examples[exampleName];
if (!example) {
  throw new Error(`Unknown example: ${exampleName}`);
}

// Use this object to set input file, key pair file, and output directory.
const dirsAndFiles = {
  outputDir: `./output/${cryptosuite}-${curveName}/${example.subDir}`,
  inputFile: example.inputFile,
  keyPairFile: params.keyPairFile
};
// File name suffix, following the ecdsa-*-2019 vectors, e.g., ECDSAP521 or
// JCSECDSAP521.
const suffix = (canonScheme === 'jcs' ? 'JCS' : '') + 'ECDSA' +
  curveName.toUpperCase();

console.log(`Cryptosuite ${cryptosuite}, curve ${params.name}, hash ${params.hashName}`);

// Create output directory for the results
const baseDir = dirsAndFiles.outputDir;
await mkdir(baseDir, {recursive: true});

jsonld.documentLoader = localLoader; // Local loader for JSON-LD

const keyPair = JSON.parse(
  await readFile(new URL(dirsAndFiles.keyPairFile, import.meta.url)));

// Read input document from a file or just specify it right here.
let document = JSON.parse(
  await readFile(new URL(dirsAndFiles.inputFile, import.meta.url)));

// RDFC-1.0 uses the cryptosuite's hash (SHA-384 or SHA-512) in place of its
// default SHA-256, via the createMessageDigest option of rdf-canonize.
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

// Signed Document Creation Steps:

// Canonize the document
let cannon = await canon(document);
console.log('Canonized unsigned document:');
console.log(cannon);
await writeFile(baseDir + `canonDoc${suffix}.txt`, cannon);

// Hash canonized document
let docHash = hash(cannon); // @noble/hash will convert string to bytes via UTF-8
console.log('Hash of canonized document in hex:');
console.log(bytesToHex(docHash));
await writeFile(baseDir + `docHash${suffix}.txt`, bytesToHex(docHash));

// Set proof options
let proofConfig = {};
proofConfig.type = 'DataIntegrityProof';
proofConfig.cryptosuite = cryptosuite;
proofConfig.created = '2026-12-07T18:00:00Z';
proofConfig.verificationMethod = 'did:key:' + keyPair.publicKeyMultibase + '#' +
  keyPair.publicKeyMultibase;
proofConfig.proofPurpose = 'assertionMethod';
proofConfig['@context'] = document['@context'];
await writeFile(baseDir + `proofConfig${suffix}.json`, JSON.stringify(proofConfig, null, 2));

// Canonize the proof config
let proofCanon = await canon(proofConfig);
console.log('Proof Configuration Canonized:');
console.log(proofCanon);
await writeFile(baseDir + `proofCanon${suffix}.txt`, proofCanon);

// Hash canonized proof config
let proofHash = hash(proofCanon);
console.log('Hash of canonized proof in hex:');
console.log(bytesToHex(proofHash));
await writeFile(baseDir + `proofHash${suffix}.txt`, bytesToHex(proofHash));

// Combine hashes (proof config hash first, then document hash)
let combinedHash = concatBytes(proofHash, docHash);
console.log(`Combined hash length: ${combinedHash.length} bytes`);
await writeFile(baseDir + `combinedHash${suffix}.txt`, bytesToHex(combinedHash));

// Sign. ECDSA hashes the message with the cryptosuite's hash; noble/curves
// takes the message digest, so the hash is done here. Signatures are
// deterministic (RFC 6979) and in the IEEE P1363 (r || s) format.
let privKey = base58btc.decode(keyPair.privateKeyMultibase);
if (bytesToHex(privKey.slice(0, 2)) !== params.privPrefix ||
    privKey.length !== params.privLength + 2) {
  throw new Error(`Private key is not a ${params.name} Multikey`);
}
privKey = privKey.slice(2); // First two bytes are the multicodec prefix
console.log(`Secret key length ${privKey.length}`);
let msgHash = hash(combinedHash);
let signature = params.curve.sign(msgHash, privKey);
let sigBytes = signature.toCompactRawBytes();
if (sigBytes.length !== params.sigLength) {
  throw new Error(`Unexpected signature length ${sigBytes.length}`);
}
console.log(`Signature length ${sigBytes.length}`);
await writeFile(baseDir + `sigHex${suffix}.txt`, bytesToHex(sigBytes));
console.log('Computed Signature from private key:');
console.log(base58btc.encode(sigBytes));
await writeFile(baseDir + `sigBTC58${suffix}.txt`, base58btc.encode(sigBytes));

// Verify (just to see we have a good private/public pair)
let pbk = base58btc.decode(keyPair.publicKeyMultibase);
if (bytesToHex(pbk.slice(0, 2)) !== params.pubPrefix ||
    pbk.length !== params.pubLength + 2) {
  throw new Error(`Public key is not a ${params.name} Multikey`);
}
pbk = pbk.slice(2);
console.log(`Public Key hex: ${bytesToHex(pbk)}, Length: ${pbk.length}`);
let result = params.curve.verify(sigBytes, msgHash, pbk);
console.log(`Signature verified: ${result}`);

// Construct Signed Document. For RDFC the proof does not carry @context;
// for JCS it is kept (injectContext, as in the ecdsa-jcs-2019 vectors).
let signedDocument = Object.assign({}, document);
if (canonScheme === 'rdfc') {
  delete proofConfig['@context'];
}
signedDocument.proof = proofConfig;
signedDocument.proof.proofValue = base58btc.encode(sigBytes);

console.log(JSON.stringify(signedDocument, null, 2));
await writeFile(baseDir + `signed${suffix}.json`, JSON.stringify(signedDocument, null, 2));
