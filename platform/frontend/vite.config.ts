import { defineConfig, loadEnv, type ProxyOptions } from 'vite'
import react from '@vitejs/plugin-react'

// https://vite.dev/config/
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')

  // Where the AthenaSec backend runs during development. Requests to /api
  // are forwarded there, so the browser treats them as the same site and
  // the backend's session cookie works.
  const backend = process.env.ATHENASEC_BACKEND_URL || env.ATHENASEC_BACKEND_URL || 'http://127.0.0.1:8010'

  // Opening the site by a Tailscale name (myserver.tailnet.ts.net) as well as by IP
  const allowedHosts = ['.ts.net']
  const apiProxy: ProxyOptions = {
    target: backend,
    changeOrigin: true,
    configure(proxy) {
      proxy.on('proxyRes', (upstream, request, response) => {
        const path = request.url?.split('?', 1)[0]
        if (!path?.startsWith('/api/v1/athena/conversations/') || !path.endsWith('/messages/stream')) return
        if (response.destroyed) {
          upstream.destroy()
          return
        }
        response.once('close', () => {
          if (!response.writableFinished) upstream.destroy()
        })
      })
    },
  }

  return {
    plugins: [react()],
    server: {
      allowedHosts,
      fs: { allow: [process.cwd()] },
      proxy: {
        '/api': apiProxy,
      },
    },
    preview: {
      allowedHosts,
      proxy: {
        '/api': apiProxy,
      },
    },
  }
})
