import { useToastStore } from '@/stores/toast'

export function useClipboard() {
  const toast = useToastStore()
  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text)
      toast.success('Disalin ke clipboard')
    } catch {
      toast.error('Gagal menyalin; salin manual dari teks')
    }
  }
  return { copy }
}
