/*
    Steps to create a signed verifiable credential in the *DataIntegrityProof*
    representation with cryptosuite "eddsa-2026" or "eddsa-jcs-2026",
    i.e., Ed448 (RFC 8032, Pure EdDSA, empty context) signatures with SHA-512
    as the hash function.

    Usage: node Ed448Create.js [rdfc|jcs] [example]
      rdfc|jcs  canonicalization scheme (defaults to rdfc)
      example   input example: "basic" (default, input/unsigned.json) or
                "employ" (input/employmentAuth.json, output in employ/ subdir)
*/

import { mkdir, readFile, writeFile } from 'fs/promises';
import jsonld from 'jsonld';
import canonicalize from 'canonicalize';
import { localLoader } from './documentLoader.js';
import { base58btc } from 'multiformats/bases/base58';
import { ed448 } from '@noble/curves/ed448';
import { sha512 } from '@noble/hashes/sha512';
import { bytesToHex, concatBytes } from '@noble/hashes/utils';

const canonScheme = process.argv[2] ?? 'rdfc';
if (!['rdfc', 'jcs'].includes(canonScheme)) {
  throw new Error(`Unknown canonicalization scheme: ${canonScheme}`);
}
const cryptosuite = canonScheme === 'rdfc' ? 'eddsa-2026' : 'eddsa-jcs-2026';

// Input examples: input file and output subdirectory for each.
const examples = {
  basic: {inputFile: './input/unsigned.json', subDir: ''},
  employ: {inputFile: './input/employmentAuth.json', subDir: 'employ/'}
};
const exampleName = process.argv[3] ?? 'basic';
const example = examples[exampleName];
if (!example) {
  throw new Error(`Unknown example: ${exampleName}`);
}

// Use this object to set input file, key pair file, and output directory.
const dirsAndFiles = {
  outputDir: `./output/${cryptosuite}/${example.subDir}`,
  inputFile: example.inputFile,
  keyPairFile: './input/ed448KeyPair.json'
};
const suffix = canonScheme === 'rdfc' ? 'Ed448RDFC' : 'Ed448JCS';

// Multicodec prefixes (varint encoded): ed448-pub 0x1203, ed448-priv 0x1311
const PUB_PREFIX = '8324';
const PRIV_PREFIX = '9126';

// Create output directory for the results
const baseDir = dirsAndFiles.outputDir;
await mkdir(baseDir, {recursive: true});

jsonld.documentLoader = localLoader; // Local loader for JSON-LD

const keyPair = JSON.parse(
  await readFile(new URL(dirsAndFiles.keyPairFile, import.meta.url)));

// Read input document from a file or just specify it right here.
let document = JSON.parse(
  await readFile(new URL(dirsAndFiles.inputFile, import.meta.url)));

async function canon(doc) {
  return canonScheme === 'rdfc' ? await jsonld.canonize(doc) : canonicalize(doc);
}

// Signed Document Creation Steps:

// Canonize the document
let cannon = await canon(document);
console.log('Canonized unsigned document:');
console.log(cannon);
await writeFile(baseDir + `canonDoc${suffix}.txt`, cannon);

// Hash canonized document
let docHash = sha512(cannon); // @noble/hash will convert string to bytes via UTF-8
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
let proofHash = sha512(proofCanon);
console.log('Hash of canonized proof in hex:');
console.log(bytesToHex(proofHash));
await writeFile(baseDir + `proofHash${suffix}.txt`, bytesToHex(proofHash));

// Combine hashes (proof config hash first, then document hash)
let combinedHash = concatBytes(proofHash, docHash);
console.log(`Combined hash length: ${combinedHash.length} bytes`);
await writeFile(baseDir + `combinedHash${suffix}.txt`, bytesToHex(combinedHash));

// Sign
let privKey = base58btc.decode(keyPair.privateKeyMultibase);
if (bytesToHex(privKey.slice(0, 2)) !== PRIV_PREFIX) {
  throw new Error('Private key is not an ed448-priv multikey');
}
privKey = privKey.slice(2); // First two bytes are the multicodec prefix
console.log(`Secret key length ${privKey.length}`);
let signature = ed448.sign(combinedHash, privKey);
console.log(`Signature length ${signature.length}`);
await writeFile(baseDir + `sigHex${suffix}.txt`, bytesToHex(signature));
console.log('Computed Signature from private key:');
console.log(base58btc.encode(signature));
await writeFile(baseDir + `sigBTC58${suffix}.txt`, base58btc.encode(signature));

// Verify (just to see we have a good private/public pair)
let pbk = base58btc.decode(keyPair.publicKeyMultibase);
if (bytesToHex(pbk.slice(0, 2)) !== PUB_PREFIX) {
  throw new Error('Public key is not an ed448-pub multikey');
}
pbk = pbk.slice(2);
console.log(`Public Key hex: ${bytesToHex(pbk)}, Length: ${pbk.length}`);
let result = ed448.verify(signature, combinedHash, pbk);
console.log(`Signature verified: ${result}`);

// Construct Signed Document. For RDFC the proof does not carry @context;
// for JCS it is kept (matches the eddsa-jcs-2022 vectors).
let signedDocument = Object.assign({}, document);
if (canonScheme === 'rdfc') {
  delete proofConfig['@context'];
}
signedDocument.proof = proofConfig;
signedDocument.proof.proofValue = base58btc.encode(signature);

console.log(JSON.stringify(signedDocument, null, 2));
await writeFile(baseDir + `signed${suffix}.json`, JSON.stringify(signedDocument, null, 2));
