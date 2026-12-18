<script setup lang="ts">
import { reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import TextField from '@/components/TextField.vue'
import { ApiError } from '@/services/api'
import { useAuthStore } from '@/stores/auth'
import { isEmail } from '@/utils/validation'

const auth = useAuthStore()
const router = useRouter()

const form = reactive({ fullName: '', email: '', password: '', confirm: '' })
const errors = reactive({ fullName: '', email: '', password: '', confirm: '' })
const serverError = ref('')
const loading = ref(false)

async function submit() {
  errors.fullName = form.fullName.trim().length >= 2 ? '' : 'Nama minimal 2 karakter'
  errors.email = isEmail(form.email) ? '' : 'Masukkan email yang valid'
  errors.password = form.password.length >= 10 ? '' : 'Password minimal 10 karakter'
  errors.confirm = form.confirm === form.password ? '' : 'Konfirmasi password tidak sama'
  serverError.value = ''
  if (Object.values(errors).some(Boolean)) return

  loading.value = true
  try {
    await auth.register(form.fullName, form.email, form.password)
    await auth.login(form.email, form.password) // langsung masuk setelah mendaftar
    await router.push('/dashboard')
  } catch (e) {
    serverError.value = e instanceof ApiError ? e.message : 'Tidak dapat terhubung ke server'
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="mx-auto w-full max-w-md rounded-lg border border-slate-200 bg-white p-8 shadow-sm">
    <h1 class="text-2xl font-semibold text-navy-900">Buat akun</h1>
    <form class="mt-6 space-y-4" novalidate @submit.prevent="submit">
      <TextField id="fullName" v-model="form.fullName" label="Nama lengkap" autocomplete="name" :error="errors.fullName" />
      <TextField id="email" v-model="form.email" label="Email" type="email" autocomplete="email" :error="errors.email" />
      <TextField id="password" v-model="form.password" label="Password (min. 10 karakter)" type="password" autocomplete="new-password" :error="errors.password" />
      <TextField id="confirm" v-model="form.confirm" label="Ulangi password" type="password" autocomplete="new-password" :error="errors.confirm" />
      <p v-if="serverError" role="alert" class="rounded bg-red-50 px-3 py-2 text-sm text-danger">{{ serverError }}</p>
      <button :disabled="loading" class="w-full rounded-md bg-navy-900 px-4 py-2 font-medium text-white hover:bg-navy-700 disabled:opacity-60">
        {{ loading ? 'Memproses…' : 'Daftar' }}
      </button>
    </form>
    <p class="mt-4 text-sm text-slate-600">
      Sudah punya akun?
      <RouterLink to="/login" class="text-accent hover:underline">Masuk</RouterLink>
    </p>
  </div>
</template>
