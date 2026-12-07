import { defineConfig } from 'vocs/config'

export default defineConfig({
  title: 'twenty.sh',
  titleTemplate: '%s — twenty.sh Docs',
  description: 'Self-hosted sites, tools, and small apps on your own domain.',
  baseUrl: 'https://twenty.sh',
  head: { base: false },
  accentColor: '#9f4629',
  colorScheme: 'light dark',
  renderStrategy: 'full-static',
  trailingSlashRedirect: false,
  iconUrl:
    "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%23141311'/%3E%3Ctext x='16' y='22' font-family='Georgia,serif' font-size='16' fill='%23faf9f6' text-anchor='middle'%3E20%3C/text%3E%3C/svg%3E",
  topNav: [
    { text: 'Docs', link: '/docs', match: '/docs' },
    { text: 'Guides', link: '/guides/deploy-cloudflare', match: '/guides' },
    { text: 'GitHub', link: 'https://github.com/TheGreatAxios/twenty', external: true },
  ],
  socials: [
    {
      icon: 'github',
      link: 'https://github.com/TheGreatAxios/twenty',
    },
  ],
  sidebar: {
    '/docs': [
      {
        text: 'Start',
        items: [
          { text: 'Installation', link: '/docs' },
          { text: 'Quickstart', link: '/docs/quickstart' },
        ],
      },
      {
        text: 'CLI',
        items: [
          { text: 'twenty push', link: '/docs/cli/push' },
          { text: 'twenty serve', link: '/docs/cli/serve' },
          { text: 'twenty domain', link: '/docs/cli/domain' },
        ],
      },
      {
        text: 'Security',
        items: [
          { text: 'Visibility', link: '/docs/security/visibility' },
          { text: 'Auth', link: '/docs/security/auth' },
          { text: 'Grants', link: '/docs/security/grants' },
        ],
      },
      {
        text: 'API',
        items: [
          { text: 'window.twenty', link: '/docs/api' },
          { text: 'twenty.db', link: '/docs/api/db' },
          { text: 'twenty.fs', link: '/docs/api/fs' },
          { text: 'twenty.id', link: '/docs/api/id' },
          { text: 'twenty.invites', link: '/docs/api/invites' },
          { text: 'twenty.apps', link: '/docs/api/apps' },
          { text: 'twenty.self', link: '/docs/api/self' },
        ],
      },
    ],
    '/guides': [
      {
        text: 'Deploying',
        items: [
          { text: 'Deploy to Cloudflare', link: '/guides/deploy-cloudflare' },
          { text: 'Self-Host with workerd', link: '/guides/self-host-workerd' },
        ],
      },
      {
        text: 'Building',
        items: [
          { text: 'Create Reusable Blocks', link: '/guides/create-reusable-blocks' },
          { text: 'Publish a Vocs Site', link: '/guides/publish-vocs-site' },
        ],
      },
    ],
  },
})
