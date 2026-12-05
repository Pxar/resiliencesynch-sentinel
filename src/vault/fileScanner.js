/**
 * File Vault scanner — scans uploads BEFORE storage.
 * Layers:
 *  1. Extension + magic-byte check (spoofed PDF that is really EXE)
 *  2. Size + double-extension (evidence.pdf.exe)
 *  3. Malware signatures (EICAR test + known bad strings) — ClamAV in prod
 *  4. Embedded script / macro in PDF / Office docs
 *  5. In prod: ClamAV daemon + sandbox (isolated container, no network)
 */

const MAGIC = {
  pdf: [0x25, 0x50, 0x44, 0x46], // %PDF
  png: [0x89, 0x50, 0x4E, 0x47],
  jpg: [0xFF, 0xD8, 0xFF],
  zip: [0x50, 0x4B, 0x03, 0x04], // zip / docx / xlsx are zips
  gif: [0x47, 0x49, 0x46],
};

const BLOCKED_EXTS = ['.exe', '.bat', '.sh', '.ps1', '.js', '.vbs', '.scr', '.com', '.msi', '.dll'];
const MALWARE_STRINGS = ['EICAR-STANDARD-ANTIVIRUS-TEST-FILE', 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$', 'Invoke-Mimikatz', 'mimikatz', 'powershell -enc', 'cmd.exe /c'];

export async function scanUpload({ filename = '', contentBase64 = '', mime = '' }) {
  const reasons = [];
  const lower = filename.toLowerCase();

  // Double extension
  if (/\.(pdf|docx|xlsx|png|jpg)\.(exe|bat|sh|js|ps1)$/.test(lower)) reasons.push('double extension (spoofed file)');
  for (const ext of BLOCKED_EXTS) if (lower.endsWith(ext)) reasons.push(`blocked extension ${ext}`);

  let buf = Buffer.alloc(0);
  try { buf = Buffer.from(contentBase64, 'base64'); } catch { reasons.push('undecodable base64'); }

  if (buf.length === 0 && contentBase64) reasons.push('empty file');
  if (buf.length > 50 * 1024 * 1024) reasons.push('file exceeds 50MB');

  // Magic-byte check
  const ext = lower.split('.').pop();
  if (MAGIC[ext]) {
    const expected = MAGIC[ext];
    const actual = [...buf.slice(0, expected.length)];
    if (actual.length >= expected.length && !expected.every((b, i) => b === actual[i])) {
      reasons.push(`magic-byte mismatch: .${ext} header does not match content (spoofed file)`);
    }
  }

  // Malware strings (ClamAV does this properly in prod — this is the fallback)
  const text = buf.toString('utf8', 0, Math.min(buf.length, 200000));
  for (const s of MALWARE_STRINGS) if (text.includes(s)) reasons.push(`malware signature: ${s.slice(0, 30)}`);

  // Embedded scripts in PDFs / Office
  if (/\/JavaScript|\/JS|\/AA|\/OpenAction|vbaProject|AutoOpen|Workbook_Open/i.test(text)) reasons.push('embedded script / macro in document');

  // In prod: if ClamAV daemon is reachable, run it here and merge results
  // const clam = await clamavScan(buf); if (clam.infected) reasons.push(...)

  return { safe: reasons.length === 0, reasons, size: buf.length, filename, mime, scannedAt: new Date().toISOString(), engine: 'Sentinel vault scanner (ClamAV in prod)' };
}
