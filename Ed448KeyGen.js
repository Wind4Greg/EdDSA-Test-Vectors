/* Used to generate as many Ed448 key pairs as desired for use in
    test vectors/examples.

    From multicodec https://github.com/multiformats/multicodec#multicodec-table
    ed448-pub   key  0x1203  draft  Ed448 public key
    ed448-priv  key  0x1311  draft  Ed448 private key

    Raw Ed448 keys (RFC 8032) are 57 bytes for both the private and public key.
*/

import { mkdir, writeFile } from 'fs/promises';
import { base58btc } from 'multiformats/bases/base58';
import { ed448 } from '@noble/curves/ed448';
import { bytesToHex, concatBytes } from '@noble/hashes/utils';
import varint from 'varint';

const ED448_PUB_PREFIX = 0x1203;
const ED448_PRIV_PREFIX = 0x1311;

const PUB_PREFIX = new Uint8Array(varint.encode(ED448_PUB_PREFIX));
const PRIV_PREFIX = new Uint8Array(varint.encode(ED448_PRIV_PREFIX));
console.log(`Public Ed448 leading bytes: ${bytesToHex(PUB_PREFIX)}`); // 8324
console.log(`Private Ed448 leading bytes: ${bytesToHex(PRIV_PREFIX)}\n`); // 9126

const NUM_KEYS = 4; // Change this to whatever you want

// Create output directory for the results
const baseDir = './output/ed448-keypairs/';
await mkdir(baseDir, {recursive: true});

let allKeys = {};
for (let i = 0; i < NUM_KEYS; i++) {
  const priv = ed448.utils.randomPrivateKey();
  const pub = ed448.getPublicKey(priv);
  allKeys['keyPair' + (i + 1)] = {
    publicKeyMultibase: base58btc.encode(concatBytes(PUB_PREFIX, pub)),
    privateKeyMultibase: base58btc.encode(concatBytes(PRIV_PREFIX, priv))
  };
}
console.log(allKeys);
await writeFile(baseDir + 'multiKeyPairs.json', JSON.stringify(allKeys, null, 2));
