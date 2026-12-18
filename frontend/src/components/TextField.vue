<script setup lang="ts">
defineProps<{ label: string; type?: string; error?: string; autocomplete?: string; id: string }>()
const model = defineModel<string>({ required: true })
</script>

<template>
  <div>
    <label :for="id" class="block text-sm font-medium text-slate-700">{{ label }}</label>
    <input
      :id="id"
      v-model="model"
      :type="type ?? 'text'"
      :autocomplete="autocomplete"
      :aria-invalid="!!error"
      class="mt-1 w-full rounded-md border bg-white px-3 py-2 outline-none focus:ring-2 focus:ring-accent"
      :class="error ? 'border-danger' : 'border-slate-300'"
    />
    <p v-if="error" class="mt-1 text-sm text-danger">{{ error }}</p>
  </div>
</template>
