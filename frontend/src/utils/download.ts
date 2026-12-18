/** Mengunduh teks sebagai berkas lokal di perangkat pengguna (tidak melewati server). */
export function downloadText(filename: string, content: string, mime = 'application/octet-stream'): void {
  const url = URL.createObjectURL(new Blob([content], { type: mime }))
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
