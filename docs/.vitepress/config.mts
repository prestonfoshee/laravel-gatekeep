import { defineConfig } from 'vitepress'

export default defineConfig({
  title: 'Gatekeep',
  description: 'Self-hosted multi-tenant enterprise SSO for Laravel.',
  base: '/laravel-gatekeep/',
  cleanUrls: true,
  srcExclude: ['SPEC.md', 'phases/**'],
  themeConfig: {
    nav: [
      { text: 'Guide', link: '/guide/install' },
      { text: 'Security', link: '/guide/security' },
      { text: 'Tenancy', link: '/tenancy' },
    ],
    sidebar: [
      {
        text: 'Guide',
        items: [
          { text: 'Install', link: '/guide/install' },
          { text: 'Quick start', link: '/guide/quick-start' },
          { text: 'Okta', link: '/guide/okta' },
          { text: 'Entra', link: '/guide/entra' },
          { text: 'Keycloak', link: '/guide/keycloak' },
          { text: 'Custom resolvers and drivers', link: '/guide/extending' },
          { text: 'Security model', link: '/guide/security' },
          { text: 'Upgrade', link: '/guide/upgrade' },
        ],
      },
      {
        text: 'Reference',
        items: [
          { text: 'Security checklist', link: '/security-checklist' },
          { text: 'Tenancy and the login form', link: '/tenancy' },
        ],
      },
    ],
    socialLinks: [
      { icon: 'github', link: 'https://github.com/prestonfoshee/laravel-gatekeep' },
    ],
    search: {
      provider: 'local',
    },
    footer: {
      message: 'MIT licensed',
      copyright: 'Gatekeep',
    },
  },
})
