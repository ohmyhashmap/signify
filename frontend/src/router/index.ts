import { createRouter, createWebHistory } from 'vue-router'
import { useAuthStore } from '@/stores/auth'

declare module 'vue-router' {
  interface RouteMeta {
    requiresAuth?: boolean
    guestOnly?: boolean
    layout?: 'auth'
  }
}

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', name: 'status', component: () => import('@/views/StatusView.vue') },
    { path: '/login', name: 'login', component: () => import('@/views/LoginView.vue'), meta: { guestOnly: true, layout: 'auth' } },
    { path: '/register', name: 'register', component: () => import('@/views/RegisterView.vue'), meta: { guestOnly: true, layout: 'auth' } },
    { path: '/keys', name: 'keys', component: () => import('@/views/KeysView.vue'), meta: { requiresAuth: true } },
    { path: '/sign', name: 'sign', component: () => import('@/views/SignView.vue'), meta: { requiresAuth: true } },
    { path: '/verify', name: 'verify', component: () => import('@/views/VerifyView.vue') },
    { path: '/inspector', name: 'inspector', component: () => import('@/views/InspectorView.vue') },
    { path: '/dashboard', name: 'dashboard', component: () => import('@/views/DashboardView.vue'), meta: { requiresAuth: true } },
    { path: '/directory', name: 'directory', component: () => import('@/views/DirectoryView.vue'), meta: { requiresAuth: true } },
    { path: '/history', name: 'history', component: () => import('@/views/HistoryView.vue'), meta: { requiresAuth: true } },
    { path: '/profile', name: 'profile', component: () => import('@/views/ProfileView.vue'), meta: { requiresAuth: true } },
    { path: '/:pathMatch(.*)*', name: 'not-found', component: () => import('@/views/NotFoundView.vue') },
  ],
})

router.beforeEach(async (to) => {
  const auth = useAuthStore()
  await auth.init()
  if (to.meta.requiresAuth && !auth.user) return { name: 'login', query: { redirect: to.fullPath } }
  if (to.meta.guestOnly && auth.user) return { name: 'dashboard' }
})

export default router
