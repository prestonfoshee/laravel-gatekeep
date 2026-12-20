import type { MouseEvent, PropsWithChildren } from 'react'

type Props = PropsWithChildren<{
    tenant: string
    basePath: string
    currentPath: string
    status?: string | null
    error?: string | null
    onNavigate: (subpath: string) => void
}>

export function isPlainClick(event: MouseEvent<HTMLAnchorElement>): boolean {
    return event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey
}

export function Layout({
    tenant,
    basePath,
    currentPath,
    status = null,
    error = null,
    onNavigate,
    children,
}: Props) {
    const normalizedBase = basePath.replace(/\/+$/, '')
    const onAttempts = currentPath === '/login-attempts' || currentPath.startsWith('/login-attempts/')

    function linkTo(subpath: string) {
        return subpath === '/' ? (normalizedBase || '/') : `${normalizedBase}${subpath}`
    }

    function handleNav(event: MouseEvent<HTMLAnchorElement>, subpath: string) {
        if (!isPlainClick(event)) {
            return
        }

        event.preventDefault()
        onNavigate(subpath)
    }

    return (
        <div className="gk-shell">
            <header className="gk-top">
                <strong>SSO admin{tenant ? ` · ${tenant}` : ''}</strong>
                <nav className="gk-nav">
                    <a
                        href={linkTo('/')}
                        aria-current={onAttempts ? undefined : 'page'}
                        onClick={(event) => handleNav(event, '/')}
                    >
                        Connections
                    </a>
                    <a
                        href={linkTo('/login-attempts')}
                        aria-current={onAttempts ? 'page' : undefined}
                        onClick={(event) => handleNav(event, '/login-attempts')}
                    >
                        Login attempts
                    </a>
                </nav>
            </header>
            {status ? <p className="gk-banner ok" role="status">{status}</p> : null}
            {error ? <p className="gk-banner bad" role="alert">{error}</p> : null}
            {children}
        </div>
    )
}
