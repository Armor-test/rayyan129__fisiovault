const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');

const asym = require('../../src/crypto/asymmetric');
const asn1 = require('../../src/crypto/asn1');
const x509 = require('../../src/crypto/x509');

test('ASN.1 DER round-trip: OID, INTEGER, SEQUENCE, SET terurut, UTCTime', () => {
  const oidBuf = asn1.oid('1.2.840.113549.1.1.11');
  assert.strictEqual(asn1.decodeOid(asn1.decodeDer(oidBuf).value), '1.2.840.113549.1.1.11');

  const now = new Date('2026-12-01T07:30:45Z');
  const timeNode = asn1.decodeDer(asn1.utcTime(now));
  assert.strictEqual(asn1.decodeUtcTime(timeNode.value).toISOString(), now.toISOString());

  // setSorted mengurutkan elemen secara leksikografis
  const s = asn1.setSorted(asn1.int(200), asn1.int(2));
  const decoded = asn1.decodeDer(s);
  assert.strictEqual(decoded.children.length, 2);
  assert.ok(Buffer.compare(decoded.children[0].raw, decoded.children[1].raw) <= 0);
});

test('createSelfSignedCert menghasilkan sertifikat X.509 v3 valid yang lolos parser sendiri & OpenSSL X509Certificate', async () => {
  const kp = await asym.generateUserKeyPair();
  const cert = x509.createSelfSignedCert({
    publicKeyPem: kp.publicKey,
    privateKeyPem: kp.privateKey,
    commonName: 'pasien_budi',
  });

  // Verifikasi oleh parser & verifier buatan sendiri
  const parsed = x509.parseAndVerifySelfSignedCert(cert.der);
  assert.strictEqual(parsed.selfSignatureValid, true);
  assert.strictEqual(parsed.subjectCN, 'pasien_budi');
  assert.strictEqual(parsed.publicKeyFingerprint, kp.fingerprint);

  // Verifikasi kompatibilitas standar oleh OpenSSL bawaan Node (X509Certificate)
  const opensslCert = new crypto.X509Certificate(cert.pem);
  assert.ok(opensslCert.subject.includes('CN=pasien_budi'));
  assert.strictEqual(opensslCert.verify(opensslCert.publicKey), true);
});

test('sertifikat X.509 yang dimodifikasi 1 bit ditolak oleh verifier', async () => {
  const kp = await asym.generateUserKeyPair();
  const cert = x509.createSelfSignedCert({
    publicKeyPem: kp.publicKey,
    privateKeyPem: kp.privateKey,
    commonName: 'pasien_asli',
  });

  const tampered = Buffer.from(cert.der);
  const idx = tampered.indexOf(Buffer.from('pasien_asli'));
  assert.ok(idx > 0);
  tampered[idx] ^= 0x01; // ubah 1 bit di subject CN

  const parsed = x509.parseAndVerifySelfSignedCert(tampered);
  assert.strictEqual(parsed.selfSignatureValid, false);
});
