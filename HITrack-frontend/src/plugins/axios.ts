import axios from 'axios'
import type { AxiosError, AxiosInstance, InternalAxiosRequestConfig, AxiosResponse } from 'axios'
import { useAuthStore } from '../stores/auth'
import router from '../router'

interface ApiError {
  message: string
  code?: string
  details?: Record<string, string[]>
}

interface ApiResponse<T = any> {
  data: T
  message?: string
}

interface CustomAxiosRequestConfig extends InternalAxiosRequestConfig {
  _retry?: boolean
}

const api: AxiosInstance = axios.create({
  baseURL: import.meta.env.VITE_API_URL || 'http://localhost:8000',
  withCredentials: true,
  headers: {
    'Content-Type': 'application/json'
  }
})

// Request interceptor
api.interceptors.request.use(
  (config: InternalAxiosRequestConfig) => {
    const authStore = useAuthStore()
    if (authStore.token) {
      config.headers.Authorization = `Bearer ${authStore.token}`
    }
    // Request intercepted
    return config
  },
  (error: AxiosError) => {
    return Promise.reject(error)
  }
)

// Response interceptor
api.interceptors.response.use(
  (response: AxiosResponse) => response,
  async (error: AxiosError<ApiError>) => {
    if (axios.isCancel(error) || !error.config) return Promise.reject(error)

    const originalRequest = error.config as CustomAxiosRequestConfig
    const isAuthRequest = originalRequest.url?.includes('auth/')
    if (error.response?.status === 401 && !originalRequest._retry && !isAuthRequest) {
      originalRequest._retry = true

      try {
        const authStore = useAuthStore()
        const refreshed = await authStore.refreshAuth()
        if (!refreshed || !authStore.token) throw new Error('Session expired')

        originalRequest.headers.Authorization = `Bearer ${authStore.token}`
        return api(originalRequest)
      } catch (refreshError) {
        useAuthStore().clearSession()
        router.push('/login')
        return Promise.reject(refreshError)
      }
    }

    // Handle other errors
    const errorMessage = error.response?.data?.message || 'An error occurred'
    console.error('API Error:', errorMessage)

    // You can add a global error notification here
    // For example, using a toast notification system

    return Promise.reject(error)
  }
)

export default api
