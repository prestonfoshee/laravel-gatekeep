import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

export default defineConfig({
    plugins: [react()],
    build: {
        outDir: 'resources/dist',
        emptyOutDir: true,
        manifest: 'manifest.json',
        rollupOptions: {
            input: 'resources/js/app.tsx',
        },
    },
    test: {
        environment: 'jsdom',
        globals: true,
        setupFiles: './resources/js/setupTests.ts',
    },
})
