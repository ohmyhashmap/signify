<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()
const router = useRouter()
const open = ref(false)

// Modul yang belum dibangun ditampilkan nonaktif, bukan tombol palsu.
const needLogin = (to: string) => ({ to: auth.user ? to : null, phase: auth.user ? null : 'Login dulu' })
const nav = computed(() => [
  { label: 'Dashboard', ...needLogin('/dashboard') },
  { label: 'Key Management', ...needLogin('/keys') },
  { label: 'Sign Document', ...needLogin('/sign') },
  { label: 'Verify Document', to: '/verify', phase: null },
  { label: 'Inspector', to: '/inspector', phase: null },
  { label: 'Public Keys', ...needLogin('/directory') },
  { label: 'Activity History', ...needLogin('/history') },
  { label: 'Profil', ...needLogin('/profile') },
  { label: 'Status Sistem', to: '/', phase: null },
])

async function logout() {
  open.value = false
  await auth.logout()
  await router.push('/login')
}
</script>

<template>
  <div class="min-h-screen lg:flex">
    <header class="flex items-center justify-between bg-navy-900 px-4 py-3 text-white lg:hidden">
      <span class="font-semibold tracking-wide">SIGNIFY</span>
      <button class="rounded px-2 py-1 ring-1 ring-white/30" :aria-expanded="open" @click="open = !open">Menu</button>
    </header>

    <aside class="flex-col bg-navy-900 text-slate-200 lg:flex lg:w-64 lg:shrink-0" :class="open ? 'flex' : 'hidden'">
      <div class="hidden px-6 py-6 text-xl font-bold tracking-wide text-white lg:block">SIGNIFY</div>
      <nav class="flex-1 space-y-1 px-3 pb-4">
        <template v-for="item in nav" :key="item.label">
          <RouterLink v-if="item.to" :to="item.to" class="block rounded-md px-3 py-2 hover:bg-navy-700" active-class="bg-navy-700 text-white" @click="open = false">
            {{ item.label }}
          </RouterLink>
          <div v-else aria-disabled="true" class="flex items-center justify-between rounded-md px-3 py-2 text-slate-500">
            <span>{{ item.label }}</span>
            <span class="rounded bg-navy-800 px-2 py-0.5 text-xs">{{ item.phase }}</span>
          </div>
        </template>
      </nav>

      <div class="border-t border-navy-700 p-4 text-sm">
        <template v-if="auth.user">
          <p class="truncate font-medium text-white">{{ auth.user.fullName }}</p>
          <p class="truncate text-slate-400">{{ auth.user.email }}</p>
          <button class="mt-3 w-full rounded-md bg-navy-700 px-3 py-2 text-white hover:bg-navy-800" @click="logout">Keluar</button>
        </template>
        <RouterLink v-else to="/login" class="block rounded-md bg-accent px-3 py-2 text-center text-white" @click="open = false">Masuk</RouterLink>
      </div>
    </aside>

    <main class="min-w-0 flex-1 p-4 sm:p-8">
      <slot />
    </main>
  </div>
</template>
