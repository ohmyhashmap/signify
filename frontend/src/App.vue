<script setup lang="ts">
import { useRoute } from 'vue-router'
import AppLayout from '@/layouts/AppLayout.vue'
import ToastHost from '@/components/ToastHost.vue'

const route = useRoute()
</script>

<template>
  <ToastHost />
  <main v-if="route.meta.layout === 'auth'" class="flex min-h-screen items-center justify-center bg-surface p-4">
    <RouterView />
  </main>
  <AppLayout v-else>
    <RouterView />
  </AppLayout>
</template>
