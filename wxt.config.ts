import preact from '@preact/preset-vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'wxt';

const e2e = process.env.VITE_MH_E2E === '1';

export default defineConfig({
  srcDir: 'src',
  vite: () => ({ plugins: [preact(), tailwindcss()] }),
  manifest: {
    name: 'MapHound',
    description: '__MSG_extDescription__',
    default_locale: 'en',
    minimum_chrome_version: '116',
    permissions: [
      'sidePanel',
      'offscreen',
      'scripting',
      'alarms',
      'activeTab',
      'declarativeNetRequestWithHostAccess',
    ],
    optional_host_permissions: ['https://*/*', 'http://*/*'],
    // E2E builds pre-grant the local test hosts, since a headless test cannot click the prompt.
    // The site itself and each third-party origin are still enabled and allowed through the UI.
    ...(e2e
      ? { host_permissions: ['http://127.0.0.1/*', 'http://localhost/*', 'http://*.mh.test/*'] }
      : {}),
    action: { default_title: 'MapHound' },
  },
});
