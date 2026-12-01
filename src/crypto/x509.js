const crypto = require('crypto');
const asn1 = require('./asn1');
const { fingerprintPublicKey } = require('./asymmetric');

const OID_SHA256_WITH_RSA = '1.2.840.113549.1.1.11';
const OID_CN = '2.5.4.3';
const OID_C = '2.5.4.6';
const OID_O = '2.5.4.10';
const OID_KEY_USAGE = '2.5.29.15';
const OID_BASIC_CONSTRAINTS = '2.5.29.19';

function buildName({ commonName, organization, country }) {
  const rdns = [];
  if (country) {
    rdns.push(asn1.set(asn1.seq(asn1.oid(OID_C), asn1.printableString(country))));
  }
  if (organization) {
    rdns.push(asn1.set(asn1.seq(asn1.oid(OID_O), asn1.utf8String(organization))));
  }
  rdns.push(asn1.set(asn1.seq(asn1.oid(OID_CN), asn1.utf8String(commonName))));
  return asn1.seq(...rdns);
}

function derToPem(der, label) {
  const b64 = der.toString('base64').match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

// Membangun sertifikat X.509 v3 self-signed yang mengikat kunci publik RSA pengguna
// ke identitas username FisioVault. Diperlukan oleh standar tanda tangan PDF
// (ISO 32000-1 / CMS SignedData) agar pembaca PDF pihak ketiga dapat memverifikasi.
function createSelfSignedCert({
  publicKeyPem,
  privateKeyPem,
  commonName,
  organization = 'FisioVault',
  country = 'ID',
  validityDays = 730,
}) {
  const serialBytes = crypto.randomBytes(16);
  serialBytes[0] &= 0x7f; // pastikan positif
  if (serialBytes[0] === 0) serialBytes[0] = 0x01;

  const algId = asn1.seq(asn1.oid(OID_SHA256_WITH_RSA), asn1.nullVal());
  const name = buildName({ commonName, organization, country });

  const now = Date.now();
  const notBefore = new Date(now - 5 * 60 * 1000); // toleransi clock skew 5 menit
  const notAfter = new Date(now + validityDays * 24 * 60 * 60 * 1000);
  const validity = asn1.seq(asn1.utcTime(notBefore), asn1.utcTime(notAfter));

  const spkiDer = crypto.createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' });

  // Extension: BasicConstraints (CA:FALSE) & KeyUsage (digitalSignature + contentCommitment)
  const basicConstraintsExt = asn1.seq(
    asn1.oid(OID_BASIC_CONSTRAINTS),
    Buffer.from([0x01, 0x01, 0xff]), // critical = TRUE
    asn1.octetString(asn1.seq())
  );
  // KeyUsage bit 0 (digitalSignature = 0x80) + bit 1 (nonRepudiation = 0x40) = 0xC0, 6 unused bits
  const keyUsageExt = asn1.seq(
    asn1.oid(OID_KEY_USAGE),
    Buffer.from([0x01, 0x01, 0xff]), // critical = TRUE
    asn1.octetString(asn1.bitString(Buffer.from([0xc0]), 6))
  );
  const extensions = asn1.contextExplicit(3, asn1.seq(basicConstraintsExt, keyUsageExt));

  const tbsCertificate = asn1.seq(
    asn1.contextExplicit(0, asn1.int(2)), // v3 (nilai 2)
    asn1.int(serialBytes),
    algId,
    name, // issuer
    validity,
    name, // subject (self-signed)
    spkiDer,
    extensions
  );

  const signer = crypto.createSign('RSA-SHA256');
  signer.update(tbsCertificate);
  const signature = signer.sign(privateKeyPem);

  const certDer = asn1.seq(tbsCertificate, algId, asn1.bitString(signature, 0));
  return {
    der: certDer,
    pem: derToPem(certDer, 'CERTIFICATE'),
    serialHex: serialBytes.toString('hex'),
  };
}

function extractCommonName(nameNode) {
  if (!nameNode || !nameNode.children) return null;
  for (const rdn of nameNode.children) {
    for (const atv of rdn.children || []) {
      const [oidNode, valNode] = atv.children || [];
      if (oidNode && valNode && asn1.decodeOid(oidNode.value) === OID_CN) {
        return valNode.value.toString('utf8');
      }
    }
  }
  return null;
}

// Mem-parsing dan memverifikasi tanda tangan diri (self-signature) sertifikat X.509
// menggunakan decoder ASN.1 buatan sendiri + verifikasi RSA-SHA256.
function parseAndVerifySelfSignedCert(certDer) {
  const root = asn1.decodeDer(certDer);
  if (root.tag !== 0x30 || !root.children || root.children.length !== 3) {
    throw new Error('Struktur sertifikat X.509 tidak valid');
  }
  const [tbsNode, sigAlgNode, sigValNode] = root.children;
  const sigAlgOid = asn1.decodeOid(sigAlgNode.children[0].value);
  if (sigAlgOid !== OID_SHA256_WITH_RSA) {
    throw new Error(`Algoritma tanda tangan sertifikat tidak didukung: ${sigAlgOid}`);
  }

  // TBSCertificate v3 memiliki [0] version di indeks 0; v1 tanpa [0] dimulai dari serial.
  const hasVersion = tbsNode.children[0].tag === 0xa0;
  const offset = hasVersion ? 1 : 0;
  const serialNode = tbsNode.children[offset];
  const issuerNode = tbsNode.children[offset + 2];
  const validityNode = tbsNode.children[offset + 3];
  const subjectNode = tbsNode.children[offset + 4];
  const spkiNode = tbsNode.children[offset + 5];

  const publicKeyObj = crypto.createPublicKey({ key: spkiNode.raw, format: 'der', type: 'spki' });
  const publicKeyPem = publicKeyObj.export({ type: 'spki', format: 'pem' });

  // BIT STRING: byte pertama adalah jumlah unused bits (0 untuk RSA signature)
  const signatureBytes = sigValNode.value.subarray(1);
  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(tbsNode.raw);
  const selfSignatureValid = verifier.verify(publicKeyPem, signatureBytes);

  return {
    selfSignatureValid,
    subjectCN: extractCommonName(subjectNode),
    issuerRaw: issuerNode.raw,
    serialRaw: serialNode.raw,
    notBefore: asn1.decodeUtcTime(validityNode.children[0].value),
    notAfter: asn1.decodeUtcTime(validityNode.children[1].value),
    publicKeyPem,
    publicKeyFingerprint: fingerprintPublicKey(publicKeyPem),
  };
}

module.exports = {
  createSelfSignedCert,
  parseAndVerifySelfSignedCert,
  derToPem,
};
