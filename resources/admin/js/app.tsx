import { useCallback, useEffect, useMemo, useState } from 'react'
import { createRoot } from 'react-dom/client'
import '../css/admin.css'
import { createApiClient, type AdminApiClient } from './api'
import { Layout } from './Components/Layout'
import ConnectionsCreate from './Pages/Connections/Create'
import ConnectionsEdit from './Pages/Connections/Edit'
import ConnectionsIndex from './Pages/Connections/Index'
import LoginAttemptsIndex from './Pages/LoginAttempts/Index'
import type { AdminConfig } from './types'

type AdminAppProps = {
    config: AdminConfig
    api?: AdminApiClient
    initialPath?: string
}

function normalizeSubpath(pathname: string, basePath: string): string {
    const normalizedBase = basePath.replace(/\/+$/, '')

    if (normalizedBase !== '' && pathname.startsWith(normalizedBase)) {
        const rest = pathname.slice(normalizedBase.length)

        return rest === '' ? '/' : rest.startsWith('/') ? rest : `/${rest}`
    }

    return pathname === '' ? '/' : pathname
}

export function AdminApp({ config, api: providedApi, initialPath }: AdminAppProps) {
    const api = useMemo(() => providedApi ?? createApiClient(config.apiBase), [providedApi, config.apiBase])
    const [subpath, setSubpath] = useState<string>(() => (
        initialPath !== undefined
            ? initialPath
            : normalizeSubpath(window.location.pathname, config.basePath)
    ))
    const [status, setStatus] = useState<string | null>(null)

    const navigate = useCallback((nextSubpath: string, flash?: string) => {
        const normalizedBase = config.basePath.replace(/\/+$/, '')
        const cleanSubpath = nextSubpath.startsWith('/') ? nextSubpath : `/${nextSubpath}`
        const target = cleanSubpath === '/' ? (normalizedBase || '/') : `${normalizedBase}${cleanSubpath}`

        window.history.pushState({}, '', target)
        setSubpath(cleanSubpath)
        setStatus(flash ?? null)
    }, [config.basePath])

    useEffect(() => {
        function handlePopState() {
            setSubpath(normalizeSubpath(window.location.pathname, config.basePath))
            setStatus(null)
        }

        window.addEventListener('popstate', handlePopState)

        return () => window.removeEventListener('popstate', handlePopState)
    }, [config.basePath])

    let content = <ConnectionsIndex api={api} basePath={config.basePath} onNavigate={navigate} onStatus={setStatus} />

    if (subpath === '/connections/create') {
        content = <ConnectionsCreate api={api} basePath={config.basePath} onNavigate={navigate} />
    } else if (subpath === '/login-attempts') {
        content = <LoginAttemptsIndex api={api} />
    } else {
        const match = subpath.match(/^\/connections\/([^/]+)$/)

        if (match?.[1]) {
            content = (
                <ConnectionsEdit
                    api={api}
                    basePath={config.basePath}
                    connectionId={decodeURIComponent(match[1])}
                    onNavigate={navigate}
                    onStatus={setStatus}
                />
            )
        }
    }

    return (
        <Layout
            tenant={config.tenant}
            basePath={config.basePath}
            currentPath={subpath}
            status={status}
            onNavigate={(next) => navigate(next)}
        >
            {content}
        </Layout>
    )
}

function mount() {
    const root = document.getElementById('gatekeep-admin-root')

    if (!root) {
        return
    }

    const raw = root.getAttribute('data-config')

    if (!raw) {
        return
    }

    const config = JSON.parse(raw) as AdminConfig
    createRoot(root).render(<AdminApp config={config} />)
}

if (typeof document !== 'undefined') {
    mount()
}
