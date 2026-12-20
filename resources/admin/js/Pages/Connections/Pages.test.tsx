import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import { ApiError, createApiClient, type AdminApiClient } from '../../api'
import { AdminApp } from '../../app'
import { emptyConnection, type AdminConfig, type ConnectionDetail } from '../../types'

const config: AdminConfig = {
    tenant: 'acme',
    basePath: '/sso/admin',
    apiBase: '/sso/admin/api',
}

const samlDetail: ConnectionDetail = {
    id: '01conn',
    secret_set: false,
    values: {
        ...emptyConnection,
        name: 'Acme Okta',
        domains: 'acme.com',
        saml: {
            ...emptyConnection.saml,
            idp_entity_id: 'https://idp.acme.test/entity',
            sso_url: 'https://idp.acme.test/sso',
            x509_certs: 'CERT-DATA',
        },
    },
    endpoints: {
        acs_url: 'https://acme.test/sso/saml/01conn/acs',
        sp_metadata_url: 'https://acme.test/sso/saml/01conn/metadata',
        oidc_callback_url: 'https://acme.test/sso/oidc/01conn/callback',
    },
}

function mockApi(overrides: Partial<AdminApiClient> = {}): AdminApiClient {
    return {
        listConnections: vi.fn().mockResolvedValue({
            tenant: 'acme',
            connections: [
                {
                    id: '01conn',
                    name: 'Acme Okta',
                    protocol: 'saml',
                    enabled: true,
                    domains: ['acme.com'],
                },
            ],
        }),
        getConnection: vi.fn().mockResolvedValue({
            tenant: 'acme',
            connection: samlDetail,
        }),
        createConnection: vi.fn().mockResolvedValue({
            tenant: 'acme',
            message: 'Connection saved.',
            connection: samlDetail,
        }),
        updateConnection: vi.fn().mockResolvedValue({
            tenant: 'acme',
            message: 'Connection saved.',
            connection: {
                ...samlDetail,
                values: { ...samlDetail.values, name: 'Acme Okta Updated' },
            },
        }),
        deleteConnection: vi.fn().mockResolvedValue(undefined),
        importMetadata: vi.fn().mockResolvedValue({
            tenant: 'acme',
            message: 'Metadata imported.',
            connection: {
                ...samlDetail,
                values: {
                    ...samlDetail.values,
                    saml: {
                        ...samlDetail.values.saml,
                        idp_entity_id: 'https://imported.acme.test/entity',
                    },
                },
            },
        }),
        testConnection: vi.fn().mockResolvedValue({
            ok: true,
            message: 'The SAML connection is ready.',
        }),
        listLoginAttempts: vi.fn().mockResolvedValue({
            tenant: 'acme',
            attempts: [
                {
                    id: 7,
                    connection: 'Acme Okta',
                    status: 'failed',
                    error_code: 'invalid_signature',
                    ip: '203.0.113.10',
                    created_at: '2026-01-01T00:00:00+00:00',
                },
            ],
        }),
        ...overrides,
    }
}

it('lists connections and deletes one after confirmation', async () => {
    const user = userEvent.setup()
    const api = mockApi()

    render(<AdminApp config={config} api={api} initialPath="/" />)

    expect(await screen.findByText('Acme Okta')).toBeInTheDocument()
    expect(screen.getByText('SSO admin · acme')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Delete' }))
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(api.deleteConnection).not.toHaveBeenCalled()

    await user.click(screen.getByRole('button', { name: 'Delete' }))
    await user.click(screen.getByRole('button', { name: 'Confirm delete' }))

    await waitFor(() => expect(api.deleteConnection).toHaveBeenCalledWith('01conn'))
    expect(screen.queryByText('Acme Okta')).not.toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('Deleted Acme Okta.')
})

it('shows validation errors on create and navigates on success', async () => {
    const user = userEvent.setup()
    const createConnection = vi.fn()
        .mockRejectedValueOnce(new ApiError(422, 'The given data was invalid.', {
            name: 'The name field is required.',
        }))
        .mockResolvedValueOnce({
            tenant: 'acme',
            message: 'Connection saved.',
            connection: samlDetail,
        })
    const api = mockApi({ createConnection })

    render(<AdminApp config={config} api={api} initialPath="/connections/create" />)

    await user.click(screen.getByRole('button', { name: 'Save connection' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('The name field is required.')

    await user.type(screen.getByLabelText('Name'), 'Acme Okta')
    await user.click(screen.getByRole('button', { name: 'Save connection' }))

    expect(await screen.findByRole('heading', { name: 'Acme Okta' })).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('Connection saved.')
})

it('edits, tests, imports metadata, and deletes a connection on the edit page', async () => {
    const user = userEvent.setup()
    const api = mockApi()

    render(<AdminApp config={config} api={api} initialPath="/connections/01conn" />)

    expect(await screen.findByRole('heading', { name: 'Acme Okta' })).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Save changes' }))
    expect(await screen.findByRole('heading', { name: 'Acme Okta Updated' })).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('Connection saved.')

    await user.click(screen.getByRole('button', { name: 'Test connection' }))
    expect(await screen.findByText('The SAML connection is ready.')).toBeInTheDocument()

    await user.type(screen.getByPlaceholderText('https://example.com/metadata'), 'https://imported.acme.test/metadata')
    await user.click(screen.getByRole('button', { name: 'Import metadata' }))
    await waitFor(() => expect(screen.getByLabelText('Entity ID')).toHaveValue('https://imported.acme.test/entity'))

    await user.click(screen.getByRole('button', { name: 'Delete connection' }))
    await user.click(screen.getByRole('button', { name: 'Confirm delete' }))

    await waitFor(() => expect(api.deleteConnection).toHaveBeenCalledWith('01conn'))
    expect(await screen.findByRole('heading', { name: 'Connections' })).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('Connection deleted.')
})

it('navigates to login attempts and renders fetched attempts', async () => {
    const user = userEvent.setup()
    const api = mockApi()

    render(<AdminApp config={config} api={api} initialPath="/" />)

    expect(await screen.findByText('Acme Okta')).toBeInTheDocument()
    await user.click(screen.getByRole('link', { name: 'Login attempts' }))

    expect(await screen.findByRole('heading', { name: 'Login attempts' })).toBeInTheDocument()
    expect(await screen.findByText('invalid_signature')).toBeInTheDocument()
})

it('attaches the csrf meta token when no xsrf cookie is present', async () => {
    document.cookie = 'XSRF-TOKEN=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/'

    const meta = document.createElement('meta')
    meta.name = 'csrf-token'
    meta.content = 'csrf-secret-token'
    document.head.appendChild(meta)

    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 204 }))
    vi.stubGlobal('fetch', fetchMock)

    try {
        const client = createApiClient('/sso/admin/api')
        await client.deleteConnection('01conn')

        expect(fetchMock).toHaveBeenCalledTimes(1)
        const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
        expect(url).toBe('/sso/admin/api/connections/01conn')
        const headers = init.headers as Headers
        expect(headers.get('X-CSRF-TOKEN')).toBe('csrf-secret-token')
        expect(headers.get('X-XSRF-TOKEN')).toBeNull()
        expect(headers.get('Accept')).toBe('application/json')
    } finally {
        vi.unstubAllGlobals()
        meta.remove()
    }
})

it('prefers the live xsrf cookie and sends it in X-XSRF-TOKEN', async () => {
    const meta = document.createElement('meta')
    meta.name = 'csrf-token'
    meta.content = 'stale-meta-token'
    document.head.appendChild(meta)
    document.cookie = `XSRF-TOKEN=${encodeURIComponent('encrypted+cookie/token=')}; path=/`

    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 204 }))
    vi.stubGlobal('fetch', fetchMock)

    try {
        const client = createApiClient('/sso/admin/api')
        await client.deleteConnection('01conn')

        expect(fetchMock).toHaveBeenCalledTimes(1)
        const [, init] = fetchMock.mock.calls[0] as [string, RequestInit]
        const headers = init.headers as Headers
        expect(headers.get('X-XSRF-TOKEN')).toBe('encrypted+cookie/token=')
        expect(headers.get('X-CSRF-TOKEN')).toBeNull()
    } finally {
        vi.unstubAllGlobals()
        meta.remove()
        document.cookie = 'XSRF-TOKEN=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/'
    }
})

it('shows banner errors on create and edit when validation keys are unmapped to visible fields', async () => {
    const user = userEvent.setup()
    const createConnection = vi.fn().mockRejectedValueOnce(
        new ApiError(422, 'The protocol field is invalid.', {
            protocol: 'Choose SAML or OIDC.',
        }),
    )
    const updateConnection = vi.fn().mockRejectedValueOnce(
        new ApiError(422, 'The redirect URI must use HTTPS.', {
            'oidc.redirect_uri': 'The redirect URI must use HTTPS.',
        }),
    )
    const api = mockApi({ createConnection, updateConnection })

    const { unmount } = render(<AdminApp config={config} api={api} initialPath="/connections/create" />)
    await user.click(screen.getByRole('button', { name: 'Save connection' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('The protocol field is invalid.')
    unmount()

    render(<AdminApp config={config} api={api} initialPath="/connections/01conn" />)
    expect(await screen.findByRole('heading', { name: 'Acme Okta' })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Save changes' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('The redirect URI must use HTTPS.')
})

it('clears the previous connection form when navigating to a missing connection id', async () => {
    const getConnection = vi.fn()
        .mockResolvedValueOnce({
            tenant: 'acme',
            connection: samlDetail,
        })
        .mockRejectedValueOnce(new ApiError(404, 'Connection not found.', {}))
    const api = mockApi({ getConnection })

    window.history.pushState({}, '', '/sso/admin/connections/01conn')
    render(<AdminApp config={config} api={api} />)

    expect(await screen.findByRole('heading', { name: 'Acme Okta' })).toBeInTheDocument()

    act(() => {
        window.history.pushState({}, '', '/sso/admin/connections/02missing')
        window.dispatchEvent(new PopStateEvent('popstate'))
    })

    expect(await screen.findByRole('alert')).toHaveTextContent('Connection not found.')
    expect(screen.queryByRole('heading', { name: 'Acme Okta' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Save changes' })).not.toBeInTheDocument()
})
