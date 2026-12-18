import { defineStore } from 'pinia'
import { ref } from 'vue'
import { api } from '@/services/api'

export interface User {
  id: string
  email: string
  fullName: string
  emailVerified: boolean
  createdAt: string
}

export const useAuthStore = defineStore('auth', () => {
  const user = ref<User | null>(null)
  const ready = ref(false)

  /** Dipanggil sekali saat aplikasi dibuka: cek apakah cookie sesi masih berlaku. */
  async function init() {
    if (ready.value) return
    try {
      user.value = await api<User>('/auth/me')
    } catch {
      user.value = null
    } finally {
      ready.value = true
    }
  }

  async function register(fullName: string, email: string, password: string) {
    await api<User>('/auth/register', { method: 'POST', body: JSON.stringify({ fullName, email, password }) })
  }

  async function login(email: string, password: string) {
    user.value = await api<User>('/auth/login', { method: 'POST', body: JSON.stringify({ email, password }) })
  }

  async function logout() {
    try {
      await api('/auth/logout', { method: 'POST' })
    } finally {
      user.value = null
    }
  }

  return { user, ready, init, register, login, logout }
})
