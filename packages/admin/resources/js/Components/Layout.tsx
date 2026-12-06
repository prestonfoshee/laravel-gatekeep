import { Link, usePage } from '@inertiajs/react'
import type { PropsWithChildren } from 'react'

type Shared = {
    tenant?: string
    flash?: {
        status?: string | null
    }
    navigation?: {
        connections: string
        attempts: string
    }
}

export function Layout({ children }: PropsWithChildren) {
    const { tenant, flash, navigation } = usePage<Shared>().props
    const current = usePage().url
    const onAttempts = navigation ? current === navigation.attempts || current.startsWith(`${navigation.attempts}/`) : false

    return (
        <div className="gk-shell">
            <header className="gk-top">
                <strong>SSO admin{tenant ? ` · ${tenant}` : ''}</strong>
                {navigation ? (
                    <nav className="gk-nav">
                        <Link href={navigation.connections} aria-current={onAttempts ? undefined : 'page'}>
                            Connections
                        </Link>
                        <Link href={navigation.attempts} aria-current={onAttempts ? 'page' : undefined}>
                            Login attempts
                        </Link>
                    </nav>
                ) : null}
            </header>
            {flash?.status ? <p className="gk-banner ok">{flash.status}</p> : null}
            {children}
        </div>
    )
}
