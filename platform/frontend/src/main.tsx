import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'

// Self-hosted Manrope for UI and headings; IBM Plex Mono for technical identifiers.
import '@fontsource-variable/manrope/wght.css'
import '@fontsource/ibm-plex-mono/400.css'
import '@fontsource/ibm-plex-mono/500.css'
// Bodoni Moda: the Visual mode's display face, cut like an inscription
import '@fontsource-variable/bodoni-moda/opsz.css'

import './styles/athenasec.css'
import './styles/react-stability.css'
import './styles/user-management-table-fix.css'
// Athena details shared by both modes, then the Visual (marble) mode
import './styles/modes.css'
// The shell: floating pills on top, the dock at the bottom
import './styles/shell.css'
// Visual mode's own layouts for the inner pages, one file per page
import './styles/visual-pages.css'
// The Athena medallion and the opening intro
import './styles/brand.css'

// Sets <html data-mode> before the first render
import './hooks/useViewMode'

import App from './App.tsx'
import BrandIntro from './components/BrandIntro'

const rootElement = document.getElementById('root')

if (!rootElement) {
  throw new Error('Root element was not found.')
}

createRoot(rootElement).render(
  <StrictMode>
    <BrowserRouter>
      <App />
      {/* After the app, so it can find the brand on the page to fly into */}
      <BrandIntro />
    </BrowserRouter>
  </StrictMode>,
)