<script setup lang="ts">
import { computed } from 'vue'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()
const joined = computed(() =>
  auth.user ? new Date(auth.user.createdAt).toLocaleDateString('id-ID', { dateStyle: 'long' }) : '',
)
</script>

<template>
  <section v-if="auth.user" class="mx-auto max-w-2xl">
    <h1 class="text-2xl font-semibold text-navy-900">Profil</h1>
    <div class="mt-6 rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
      <dl class="grid grid-cols-[10rem_1fr] gap-y-2 text-sm">
        <dt class="text-slate-500">Nama lengkap</dt><dd>{{ auth.user.fullName }}</dd>
        <dt class="text-slate-500">Email</dt><dd>{{ auth.user.email }}</dd>
        <dt class="text-slate-500">Status email</dt>
        <dd>{{ auth.user.emailVerified ? 'Terverifikasi' : 'Belum terverifikasi' }}</dd>
        <dt class="text-slate-500">Bergabung</dt><dd>{{ joined }}</dd>
      </dl>
    </div>
  </section>
</template>
