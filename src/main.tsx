import '@fontsource/plus-jakarta-sans/400.css';
import '@fontsource/plus-jakarta-sans/500.css';
import '@fontsource/plus-jakarta-sans/600.css';
import '@fontsource/plus-jakarta-sans/700.css';
import '@fontsource/jetbrains-mono/400.css';
import '@fontsource/jetbrains-mono/500.css';
import '@fontsource/jetbrains-mono/600.css';
import { createRoot } from 'react-dom/client';
import App from './App.tsx';
import './index.css';

const rootEl = document.getElementById('root')!;
if (window.self !== window.top) {
  // Clickjacking defense for static hosts (e.g. GitHub Pages) that cannot send frame-ancestors headers.
  const notice = document.createElement('p');
  notice.textContent =
    'VulnLens cannot run inside an embedded frame. Open the application directly in a top-level browser tab.';
  notice.className = 'p-6 text-sm text-foreground';
  rootEl.replaceChildren(notice);
} else {
  createRoot(rootEl).render(<App />);
}
