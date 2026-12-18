/** Validasi dan pemeriksaan berkas dokumen sebelum ditandatangani (semua lokal di browser). */

export const ALLOWED_TYPES: Record<string, string> = {
  pdf: 'application/pdf',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  txt: 'text/plain',
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
}

/** Batas praktis: Web Crypto membutuhkan seluruh berkas di memori. */
export const MAX_DOCUMENT_BYTES = 100 * 1024 * 1024

export class DocumentError extends Error {}

export const extensionOf = (name: string): string => {
  const i = name.lastIndexOf('.')
  return i > 0 ? name.slice(i + 1).toLowerCase() : ''
}

export const mimeForName = (name: string): string => ALLOWED_TYPES[extensionOf(name)] ?? 'application/octet-stream'

export function checkDocumentFile(file: { name: string; size: number }): void {
  const ext = extensionOf(file.name)
  if (!ALLOWED_TYPES[ext]) {
    throw new DocumentError('Format tidak didukung. Gunakan PDF, DOCX, TXT, PNG, atau JPG/JPEG.')
  }
  if (file.size === 0) throw new DocumentError('Berkas kosong tidak dapat ditandatangani.')
  if (file.size > MAX_DOCUMENT_BYTES) {
    throw new DocumentError(`Berkas terlalu besar (maks. ${formatBytes(MAX_DOCUMENT_BYTES)}).`)
  }
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / 1024 / 1024).toFixed(1)} MB`
}

const startsWith = (b: Uint8Array, sig: number[], offset = 0) => sig.every((v, i) => b[offset + i] === v)
const ascii = (b: Uint8Array) => String.fromCharCode(...b)

/**
 * Peringatan lunak bila isi berkas tampak tidak sesuai ekstensinya (mis. PDF rusak).
 * Tidak memblokir: tanda tangan tetap sah atas byte apa pun, tetapi pengguna perlu tahu.
 */
export function magicWarning(name: string, head: Uint8Array): string | null {
  const ext = extensionOf(name)
  const bad = (what: string) => `Isi berkas tidak tampak seperti ${what}. Pastikan berkas tidak rusak sebelum ditandatangani.`
  switch (ext) {
    case 'pdf':
      return ascii(head.slice(0, 1024)).includes('%PDF-') ? null : bad('PDF')
    case 'png':
      return startsWith(head, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) ? null : bad('PNG')
    case 'jpg':
    case 'jpeg':
      return startsWith(head, [0xff, 0xd8, 0xff]) ? null : bad('JPEG')
    case 'docx':
      return startsWith(head, [0x50, 0x4b, 0x03, 0x04]) ? null : bad('DOCX')
    case 'txt':
      return head.slice(0, 8192).includes(0) ? 'Berkas TXT berisi data biner; mungkin bukan teks biasa.' : null
    default:
      return null
  }
}

export async function readDocument(file: Blob): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await file.arrayBuffer())
}
