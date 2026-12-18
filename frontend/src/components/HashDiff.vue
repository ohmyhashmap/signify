<script setup lang="ts">
// Menampilkan hash dengan karakter yang berbeda disorot, agar efek avalanche terlihat jelas.
const props = defineProps<{ value: string; other: string | null }>()
const chars = () => Array.from(props.value, (c, i) => ({ c, diff: props.other !== null && props.other[i] !== c }))
</script>

<template>
  <p class="break-all font-mono text-xs leading-6">
    <span v-for="(x, i) in chars()" :key="i" :class="x.diff ? 'rounded bg-red-100 font-bold text-danger' : ''">{{ x.c }}</span>
  </p>
</template>
