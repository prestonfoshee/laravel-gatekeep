import { createInertiaApp } from '@inertiajs/react'
import { createRoot } from 'react-dom/client'
import type { ComponentType } from 'react'
import '../css/admin.css'

type PageModule = {
    default: ComponentType
}

const pages = import.meta.glob<PageModule>('./Pages/**/*.tsx', { eager: true })

createInertiaApp({
    resolve(name) {
        const page = pages[`./Pages/${name}.tsx`]

        if (!page) {
            throw new Error(`Missing admin page: ${name}`)
        }

        return page.default
    },
    setup({ el, App, props }) {
        if (el === null) {
            return
        }

        createRoot(el).render(<App {...props} />)
    },
})
