import { defineStore } from 'pinia'
import { ref } from 'vue'

export interface Toast {
  id: number
  type: 'success' | 'error'
  text: string
}

export const useToastStore = defineStore('toast', () => {
  const items = ref<Toast[]>([])
  let seq = 0

  function push(type: Toast['type'], text: string) {
    const id = ++seq
    items.value.push({ id, type, text })
    setTimeout(() => dismiss(id), 6000)
  }
  const dismiss = (id: number) => {
    items.value = items.value.filter((t) => t.id !== id)
  }

  return { items, dismiss, success: (t: string) => push('success', t), error: (t: string) => push('error', t) }
})
