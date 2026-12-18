<script setup lang="ts">
import { reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import TextField from '@/components/TextField.vue'
import { ApiError } from '@/services/api'
import { useAuthStore } from '@/stores/auth'
import { isEmail, safeRedirect } from '@/utils/validation'

const auth = useAuthStore()
const router = useRouter()
const route = useRoute()

const form = reactive({ email: '', password: '' })
const errors = reactive({ email: '', password: '' })
const serverError = ref('')
const loading = ref(false)

async function submit() {
  errors.email = isEmail(form.email) ? '' : 'Masukkan email yang valid'
  errors.password = form.password ? '' : 'Password wajib diisi'
  serverError.value = ''
  if (errors.email || errors.password) return

  loading.value = true
  try {
    await auth.login(form.email, form.password)
    await router.push(safeRedirect(route.query.redirect))
  } catch (e) {
    serverError.value = e instanceof ApiError ? e.message : 'Tidak dapat terhubung ke server'
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="mx-auto w-full max-w-md rounded-lg border border-slate-200 bg-white p-8 shadow-sm">
    <h1 class="text-2xl font-semibold text-navy-900">Masuk ke SIGNIFY</h1>
    <form class="mt-6 space-y-4" novalidate @submit.prevent="submit">
      <TextField id="email" v-model="form.email" label="Email" type="email" autocomplete="email" :error="errors.email" />
      <TextField id="password" v-model="form.password" label="Password" type="password" autocomplete="current-password" :error="errors.password" />
      <p v-if="serverError" role="alert" class="rounded bg-red-50 px-3 py-2 text-sm text-danger">{{ serverError }}</p>
      <button :disabled="loading" class="w-full rounded-md bg-navy-900 px-4 py-2 font-medium text-white hover:bg-navy-700 disabled:opacity-60">
        {{ loading ? 'Memproses…' : 'Masuk' }}
      </button>
    </form>
    <p class="mt-4 text-sm text-slate-600">
      Belum punya akun?
      <RouterLink to="/register" class="text-accent hover:underline">Daftar</RouterLink>
    </p>
  </div>
</template>
