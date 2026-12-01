const crypto = require('crypto');
const { PDFDocument, PDFName, PDFString, PDFHexString, PDFNumber, PDFArray } = require('pdf-lib');

const asn1 = require('./asn1');
const x509 = require('./x509');

const OID_DATA = '1.2.840.113549.1.7.1';
const OID_SIGNED_DATA = '1.2.840.113549.1.7.2';
const OID_SHA256 = '2.16.840.1.101.3.4.2.1';
const OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1';
const OID_CONTENT_TYPE = '1.2.840.113549.1.9.3';
const OID_MESSAGE_DIGEST = '1.2.840.113549.1.9.4';
const OID_SIGNING_TIME = '1.2.840.113549.1.9.5';

const SIGNATURE_HEX_LEN = 8192; // 4096 byte ruang untuk CMS SignedData + sertifikat X.509
const BYTERANGE_PLACEHOLDER = [0, 1111111111, 2222222222, 3333333333];

function formatPdfDate(date) {
  const pad = (n) => String(n).padStart(2, '0');
  return (
    `D:${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}` +
    `${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`
  );
}

// Membangun struktur CMS/PKCS#7 SignedData (RFC 5652, detached) secara mandiri
// menggunakan encoder ASN.1 DER dan primitif hash + RSA-SHA256 dari Node crypto.
function buildCmsSignedData({ pdfDigest, certDer, privateKeyPem, signingDate }) {
  const certInfo = x509.parseAndVerifySelfSignedCert(certDer);

  const sha256AlgId = asn1.seq(asn1.oid(OID_SHA256), asn1.nullVal());
  const rsaAlgId = asn1.seq(asn1.oid(OID_RSA_ENCRYPTION), asn1.nullVal());

  // Atribut yang ditandatangani (RFC 5652 §5.3): contentType, signingTime, messageDigest.
  // Diurutkan secara DER (setSorted) lalu ditandatangani dengan tag SET (0x31).
  const attrContentType = asn1.seq(asn1.oid(OID_CONTENT_TYPE), asn1.set(asn1.oid(OID_DATA)));
  const attrSigningTime = asn1.seq(asn1.oid(OID_SIGNING_TIME), asn1.set(asn1.utcTime(signingDate)));
  const attrMessageDigest = asn1.seq(asn1.oid(OID_MESSAGE_DIGEST), asn1.set(asn1.octetString(pdfDigest)));

  const signedAttrsSet = asn1.setSorted(attrContentType, attrSigningTime, attrMessageDigest);

  // Tanda tangani DER SET of signedAttrs dengan kunci privat pemilik (RSA-SHA256)
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(signedAttrsSet);
  const signatureBytes = signer.sign(privateKeyPem);

  // Di dalam SignerInfo, signedAttrs dikodekan dengan tag implisit [0] (0xA0)
  const signedAttrsDecoded = asn1.decodeDer(signedAttrsSet);
  const signedAttrsImplicit = asn1.contextImplicit(0, signedAttrsDecoded.value, true);

  const issuerAndSerial = asn1.seq(certInfo.issuerRaw, certInfo.serialRaw);

  const signerInfo = asn1.seq(
    asn1.int(1), // CMSVersion = 1 (IssuerAndSerialNumber)
    issuerAndSerial,
    sha256AlgId,
    signedAttrsImplicit,
    rsaAlgId,
    asn1.octetString(signatureBytes)
  );

  const signedData = asn1.seq(
    asn1.int(1), // SignedData version = 1
    asn1.set(sha256AlgId),
    asn1.seq(asn1.oid(OID_DATA)), // detached: eContent dikosongkan
    asn1.contextImplicit(0, certDer, true), // [0] IMPLICIT CertificateSet
    asn1.set(signerInfo)
  );

  // ContentInfo ::= SEQUENCE { contentType id-signedData, content [0] EXPLICIT SignedData }
  return asn1.seq(asn1.oid(OID_SIGNED_DATA), asn1.contextExplicit(0, signedData));
}

// Menyematkan placeholder tanda tangan (/Type /Sig, /SubFilter /adbe.pkcs7.detached)
// ke PDF memakai pdf-lib, lalu menghitung ByteRange, SHA-256, dan CMS SignedData sendiri.
async function signPdf(pdfBuffer, { privateKeyPem, certDer, signerName, reason = 'Disahkan melalui FisioVault', signingDate = new Date() }) {
  if (!Buffer.isBuffer(pdfBuffer) || pdfBuffer.subarray(0, 5).toString('ascii') !== '%PDF-') {
    throw new Error('File bukan dokumen PDF yang valid');
  }

  const pdfDoc = await PDFDocument.load(pdfBuffer, { updateMetadata: false, ignoreEncryption: false });
  const context = pdfDoc.context;
  const pages = pdfDoc.getPages();
  if (pages.length === 0) throw new Error('Dokumen PDF tidak memiliki halaman');
  const firstPage = pages[0];

  const byteRangeArr = PDFArray.withContext(context);
  for (const n of BYTERANGE_PLACEHOLDER) byteRangeArr.push(PDFNumber.of(n));

  const sigDict = context.obj({
    Type: PDFName.of('Sig'),
    Filter: PDFName.of('Adobe.PPKLite'),
    SubFilter: PDFName.of('adbe.pkcs7.detached'),
    ByteRange: byteRangeArr,
    Contents: PDFHexString.of('0'.repeat(SIGNATURE_HEX_LEN)),
    Name: PDFString.of(signerName),
    Reason: PDFString.of(reason),
    M: PDFString.of(formatPdfDate(signingDate)),
  });
  const sigDictRef = context.register(sigDict);

  const widgetDict = context.obj({
    Type: PDFName.of('Annot'),
    Subtype: PDFName.of('Widget'),
    FT: PDFName.of('Sig'),
    Rect: [0, 0, 0, 0],
    V: sigDictRef,
    T: PDFString.of(`FisioVaultSig_${Date.now()}`),
    F: PDFNumber.of(132), // Print | Locked
    P: firstPage.ref,
  });
  const widgetRef = context.register(widgetDict);

  // Tambahkan widget ke /Annots halaman pertama
  const existingAnnots = firstPage.node.lookupMaybe(PDFName.of('Annots'), PDFArray);
  if (existingAnnots) {
    existingAnnots.push(widgetRef);
  } else {
    firstPage.node.set(PDFName.of('Annots'), context.obj([widgetRef]));
  }

  // Daftarkan field tanda tangan di /AcroForm pada Catalog
  const catalog = pdfDoc.catalog;
  let acroForm = catalog.lookupMaybe(PDFName.of('AcroForm'), pdfDoc.context.obj({}).constructor);
  if (acroForm) {
    const fields = acroForm.lookupMaybe(PDFName.of('Fields'), PDFArray);
    if (fields) {
      fields.push(widgetRef);
    } else {
      acroForm.set(PDFName.of('Fields'), context.obj([widgetRef]));
    }
    acroForm.set(PDFName.of('SigFlags'), PDFNumber.of(3));
  } else {
    catalog.set(
      PDFName.of('AcroForm'),
      context.obj({
        Fields: [widgetRef],
        SigFlags: 3,
      })
    );
  }

  // Simpan tanpa object streams agar struktur xref klasik dan /ByteRange mudah dibaca
  const prepared = Buffer.from(await pdfDoc.save({ useObjectStreams: false }));

  // Cari posisi placeholder /ByteRange dan /Contents <0000...>
  const brNeedle = Buffer.from(`[ ${BYTERANGE_PLACEHOLDER.join(' ')} ]`, 'ascii');
  const brStart = prepared.lastIndexOf(brNeedle);
  if (brStart === -1) {
    throw new Error('Gagal menemukan placeholder ByteRange di PDF');
  }

  const contentsNeedle = Buffer.from(`<${'0'.repeat(SIGNATURE_HEX_LEN)}>`, 'ascii');
  const contentsStart = prepared.indexOf(contentsNeedle, brStart);
  if (contentsStart === -1) {
    throw new Error('Gagal menemukan placeholder Contents di PDF');
  }
  const contentsEnd = contentsStart + contentsNeedle.length;

  // Hitung dan tulis ByteRange sebenarnya (dipadding spasi agar panjang byte tidak berubah)
  const actualBr = `[ 0 ${contentsStart} ${contentsEnd} ${prepared.length - contentsEnd} ]`;
  if (actualBr.length > brNeedle.length) {
    throw new Error('Panjang ByteRange melebihi ruang placeholder');
  }
  prepared.write(actualBr.padEnd(brNeedle.length, ' '), brStart, 'ascii');

  // Hitung SHA-256 atas seluruh byte PDF KECUALI isi /Contents <...>
  const hash = crypto.createHash('sha256');
  hash.update(prepared.subarray(0, contentsStart));
  hash.update(prepared.subarray(contentsEnd));
  const pdfDigest = hash.digest();

  // Bangun CMS SignedData dan sematkan sebagai hex di dalam <...>
  const cmsDer = buildCmsSignedData({ pdfDigest, certDer, privateKeyPem, signingDate });
  const cmsHex = cmsDer.toString('hex');
  if (cmsHex.length > SIGNATURE_HEX_LEN) {
    throw new Error('Ukuran CMS SignedData melebihi ruang Contents');
  }
  prepared.write(cmsHex.padEnd(SIGNATURE_HEX_LEN, '0'), contentsStart + 1, 'ascii');

  return prepared;
}

function extractPdfStringField(section, key) {
  const re = new RegExp(`/${key}\\s*\\(([^)]*)\\)`);
  const m = re.exec(section);
  return m ? m[1] : null;
}

// Memverifikasi tanda tangan digital tertanam pada PDF secara mandiri:
// 1) Ekstrak /ByteRange dan /Contents, 2) cek cakupan seluruh file,
// 3) hitung ulang SHA-256, 4) decode CMS SignedData & sertifikat X.509,
// 5) cocokkan messageDigest dan verifikasi RSA-SHA256 atas signedAttrs.
function verifyPdfSignature(pdfBuffer) {
  if (!Buffer.isBuffer(pdfBuffer) || pdfBuffer.subarray(0, 5).toString('ascii') !== '%PDF-') {
    throw new Error('File bukan dokumen PDF yang valid');
  }

  const latin = pdfBuffer.toString('latin1');
  const brMatches = [...latin.matchAll(/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g)];
  if (brMatches.length === 0) {
    return {
      signed: false,
      valid: false,
      reasonMessage: 'Dokumen PDF belum memiliki tanda tangan digital tertanam',
    };
  }

  // Ambil tanda tangan terakhir di PDF
  const lastBr = brMatches[brMatches.length - 1];
  const [a, b, c, d] = [1, 2, 3, 4].map((i) => Number(lastBr[i]));

  if (a !== 0 || b <= 0 || c <= b || d <= 0 || c + d > pdfBuffer.length) {
    return {
      signed: true,
      valid: false,
      reasonMessage: 'Struktur ByteRange tidak valid atau rusak',
    };
  }

  // Pastikan byte yang dikecualikan dari hash benar-benar berupa hex string <...>
  if (pdfBuffer[b] !== 0x3c || pdfBuffer[c - 1] !== 0x3e) {
    return {
      signed: true,
      valid: false,
      reasonMessage: 'Rentang Contents tidak cocok dengan ByteRange',
    };
  }

  // Deteksi serangan incremental/trailing bytes di luar ByteRange
  const wholeFileCovered = c + d === pdfBuffer.length;

  // Hitung ulang SHA-256 atas dua segmen ByteRange
  const hash = crypto.createHash('sha256');
  hash.update(pdfBuffer.subarray(a, a + b));
  hash.update(pdfBuffer.subarray(c, c + d));
  const actualDigest = hash.digest();

  // Ekstrak hex CMS DER dari dalam <...>
  const hexStr = pdfBuffer.subarray(b + 1, c - 1).toString('ascii').replace(/\s+/g, '');
  if (!hexStr || hexStr.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hexStr)) {
    return { signed: true, valid: false, reasonMessage: 'Isi /Contents bukan hex yang valid' };
  }
  const cmsPadded = Buffer.from(hexStr, 'hex');

  // Decode CMS ContentInfo -> SignedData (mengabaikan padding nol di belakang DER)
  let contentInfo;
  try {
    contentInfo = asn1.decodeDer(cmsPadded, 0);
  } catch (err) {
    return { signed: true, valid: false, reasonMessage: `Struktur CMS DER rusak: ${err.message}` };
  }

  if (contentInfo.tag !== 0x30 || !contentInfo.children || contentInfo.children.length < 2) {
    return { signed: true, valid: false, reasonMessage: 'ContentInfo CMS tidak valid' };
  }
  if (asn1.decodeOid(contentInfo.children[0].value) !== OID_SIGNED_DATA) {
    return { signed: true, valid: false, reasonMessage: 'ContentType CMS bukan SignedData' };
  }

  const signedData = contentInfo.children[1].children[0];
  // SignedData: version, digestAlgorithms, encapContentInfo, [0] certificates, signerInfos
  const certsNode = signedData.children.find((ch) => ch.tag === 0xa0);
  const signerInfosNode = signedData.children[signedData.children.length - 1];
  if (!certsNode || !certsNode.children || certsNode.children.length === 0) {
    return { signed: true, valid: false, reasonMessage: 'Sertifikat penandatangan tidak ditemukan di CMS' };
  }
  if (!signerInfosNode || signerInfosNode.tag !== 0x31 || signerInfosNode.children.length === 0) {
    return { signed: true, valid: false, reasonMessage: 'SignerInfo tidak ditemukan di CMS' };
  }

  const certDer = certsNode.children[0].raw;
  const certInfo = x509.parseAndVerifySelfSignedCert(certDer);

  const signerInfo = signerInfosNode.children[0];
  const signedAttrsNode = signerInfo.children.find((ch) => ch.tag === 0xa0);
  const sigOctetNode = signerInfo.children[signerInfo.children.length - 1];
  if (!signedAttrsNode || !sigOctetNode || sigOctetNode.tag !== 0x04) {
    return { signed: true, valid: false, reasonMessage: 'SignerInfo tidak lengkap (signedAttrs/signature hilang)' };
  }

  // Ambil messageDigest & signingTime dari signedAttrs
  let embeddedDigest = null;
  let signingTime = null;
  for (const attr of signedAttrsNode.children || []) {
    const [oidNode, valSetNode] = attr.children || [];
    if (!oidNode || !valSetNode || !valSetNode.children || !valSetNode.children[0]) continue;
    const attrOid = asn1.decodeOid(oidNode.value);
    if (attrOid === OID_MESSAGE_DIGEST) {
      embeddedDigest = valSetNode.children[0].value;
    } else if (attrOid === OID_SIGNING_TIME) {
      signingTime = asn1.decodeUtcTime(valSetNode.children[0].value);
    }
  }

  if (!embeddedDigest || embeddedDigest.length !== 32) {
    return { signed: true, valid: false, reasonMessage: 'Atribut messageDigest SHA-256 tidak ditemukan' };
  }

  const digestMatches = crypto.timingSafeEqual(actualDigest, embeddedDigest);

  // Per RFC 5652 §5.4: saat verifikasi, tag implisit 0xA0 diubah menjadi tag SET 0x31
  const signedAttrsAsSet = asn1.tlv(0x31, signedAttrsNode.value);
  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(signedAttrsAsSet);
  const signatureValid = verifier.verify(certInfo.publicKeyPem, sigOctetNode.value);

  const dictSlice = latin.slice(Math.max(0, lastBr.index - 400), Math.min(latin.length, c + 400));
  const signerName = extractPdfStringField(dictSlice, 'Name') || certInfo.subjectCN;
  const reason = extractPdfStringField(dictSlice, 'Reason');

  const valid = Boolean(digestMatches && signatureValid && certInfo.selfSignatureValid && wholeFileCovered);
  let reasonMessage = 'Tanda tangan digital valid dan dokumen utuh';
  if (!wholeFileCovered) reasonMessage = 'Dokumen memiliki byte tambahan di luar cakupan tanda tangan (ByteRange)';
  else if (!digestMatches) reasonMessage = 'Integritas gagal: isi dokumen telah diubah setelah ditandatangani';
  else if (!signatureValid) reasonMessage = 'Tanda tangan kriptografi tidak valid';
  else if (!certInfo.selfSignatureValid) reasonMessage = 'Sertifikat penandatangan rusak atau tidak valid';

  return {
    signed: true,
    valid,
    wholeFileCovered,
    digestMatches,
    signatureValid,
    certValid: certInfo.selfSignatureValid,
    signerName,
    subjectCN: certInfo.subjectCN,
    reason,
    signingTime: signingTime ? signingTime.toISOString() : null,
    publicKeyFingerprint: certInfo.publicKeyFingerprint,
    pdfSha256: actualDigest.toString('hex'),
    reasonMessage,
  };
}

module.exports = {
  signPdf,
  verifyPdfSignature,
};
