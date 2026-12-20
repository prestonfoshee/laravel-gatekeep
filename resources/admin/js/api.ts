import type {
    Attempt,
    ConnectionDetail,
    ConnectionRow,
    ConnectionTestResult,
    ConnectionValues,
} from './types'

export class ApiError extends Error {
    status: number
    errors: Record<string, string>

    constructor(status: number, message: string, errors: Record<string, string> = {}) {
        super(message)
        this.name = 'ApiError'
        this.status = status
        this.errors = errors
    }
}

export type AdminApiClient = {
    listConnections: () => Promise<{ tenant: string; connections: ConnectionRow[] }>
    getConnection: (id: string) => Promise<{ tenant: string; connection: ConnectionDetail }>
    createConnection: (values: ConnectionValues) => Promise<{ tenant: string; message: string; connection: ConnectionDetail }>
    updateConnection: (id: string, values: ConnectionValues) => Promise<{ tenant: string; message: string; connection: ConnectionDetail }>
    deleteConnection: (id: string) => Promise<void>
    importMetadata: (id: string, data: FormData) => Promise<{ tenant: string; message: string; connection: ConnectionDetail }>
    testConnection: (id: string) => Promise<ConnectionTestResult>
    listLoginAttempts: () => Promise<{ tenant: string; attempts: Attempt[] }>
}

export type CsrfHeader = {
    header: 'X-XSRF-TOKEN' | 'X-CSRF-TOKEN'
    value: string
}

export function readCsrfHeader(): CsrfHeader | null {
    const match = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/)

    if (match?.[1]) {
        try {
            const decoded = decodeURIComponent(match[1])

            if (decoded !== '') {
                return { header: 'X-XSRF-TOKEN', value: decoded }
            }
        } catch {
            return { header: 'X-XSRF-TOKEN', value: match[1] }
        }
    }

    const meta = document.querySelector<HTMLMetaElement>('meta[name="csrf-token"]')

    if (meta?.content) {
        return { header: 'X-CSRF-TOKEN', value: meta.content }
    }

    return null
}

function flattenErrors(raw: unknown): Record<string, string> {
    if (typeof raw !== 'object' || raw === null) {
        return {}
    }

    const result: Record<string, string> = {}

    for (const [key, value] of Object.entries(raw)) {
        if (typeof value === 'string' && value !== '') {
            result[key] = value
        } else if (Array.isArray(value) && typeof value[0] === 'string' && value[0] !== '') {
            result[key] = value[0]
        }
    }

    return result
}

async function request<T>(url: string, init: RequestInit = {}): Promise<T> {
    const method = (init.method ?? 'GET').toUpperCase()
    const headers = new Headers(init.headers)
    headers.set('Accept', 'application/json')
    headers.set('X-Requested-With', 'XMLHttpRequest')

    if (method !== 'GET' && method !== 'HEAD') {
        const csrf = readCsrfHeader()

        if (csrf !== null) {
            headers.set(csrf.header, csrf.value)
        }
    }

    const response = await fetch(url, {
        ...init,
        method,
        headers,
        credentials: 'same-origin',
    })

    if (response.status === 204) {
        return undefined as T
    }

    const text = await response.text()
    let payload: unknown = null

    if (text !== '') {
        try {
            payload = JSON.parse(text) as unknown
        } catch {
            payload = null
        }
    }

    if (!response.ok) {
        const record = typeof payload === 'object' && payload !== null ? (payload as Record<string, unknown>) : {}
        const message = typeof record.message === 'string' && record.message !== ''
            ? record.message
            : `Request failed with status ${response.status}.`

        throw new ApiError(response.status, message, flattenErrors(record.errors))
    }

    return payload as T
}

export function createApiClient(apiBase: string): AdminApiClient {
    const base = apiBase.replace(/\/+$/, '')

    return {
        listConnections: () => request(`${base}/connections`),
        getConnection: (id) => request(`${base}/connections/${encodeURIComponent(id)}`),
        createConnection: (values) => request(`${base}/connections`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(values),
        }),
        updateConnection: (id, values) => request(`${base}/connections/${encodeURIComponent(id)}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(values),
        }),
        deleteConnection: (id) => request(`${base}/connections/${encodeURIComponent(id)}`, {
            method: 'DELETE',
        }),
        importMetadata: (id, data) => request(`${base}/connections/${encodeURIComponent(id)}/metadata`, {
            method: 'POST',
            body: data,
        }),
        testConnection: (id) => request(`${base}/connections/${encodeURIComponent(id)}/test`, {
            method: 'POST',
        }),
        listLoginAttempts: () => request(`${base}/login-attempts`),
    }
}
