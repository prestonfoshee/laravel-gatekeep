import { useEffect, useState, type MouseEvent } from 'react'
import { ApiError, type AdminApiClient } from '../../api'
import { ConnectionForm, hasUnmappedConnectionErrors } from '../../Components/ConnectionForm'
import { isPlainClick } from '../../Components/Layout'
import { MetadataImportForm } from '../../Components/MetadataImportForm'
import type { ConnectionDetail, ConnectionTestResult, ConnectionValues } from '../../types'

type Props = {
    api: AdminApiClient
    basePath: string
    connectionId: string
    onNavigate: (subpath: string, flash?: string) => void
    onStatus: (message: string) => void
}

export default function Edit({ api, basePath, connectionId, onNavigate, onStatus }: Props) {
    const [connection, setConnection] = useState<ConnectionDetail | null>(null)
    const [values, setValues] = useState<ConnectionValues | null>(null)
    const [errors, setErrors] = useState<Record<string, string>>({})
    const [bannerError, setBannerError] = useState<string | null>(null)
    const [loading, setLoading] = useState(true)
    const [submitting, setSubmitting] = useState(false)
    const [testing, setTesting] = useState(false)
    const [testResult, setTestResult] = useState<ConnectionTestResult | null>(null)
    const [confirmDelete, setConfirmDelete] = useState(false)
    const [deleting, setDeleting] = useState(false)

    const normalizedBase = basePath.replace(/\/+$/, '')

    useEffect(() => {
        let active = true
        setConnection(null)
        setValues(null)
        setLoading(true)
        setBannerError(null)
        setErrors({})
        setTestResult(null)
        setConfirmDelete(false)

        api.getConnection(connectionId)
            .then((response) => {
                if (active) {
                    setConnection(response.connection)
                    setValues(response.connection.values)
                }
            })
            .catch((caught: unknown) => {
                if (active) {
                    setBannerError(caught instanceof ApiError ? caught.message : 'Unable to load connection.')
                }
            })
            .finally(() => {
                if (active) {
                    setLoading(false)
                }
            })

        return () => {
            active = false
        }
    }, [api, connectionId])

    async function handleSubmit() {
        if (!connection || !values) {
            return
        }

        setSubmitting(true)
        setErrors({})
        setBannerError(null)

        try {
            const response = await api.updateConnection(connection.id, values)
            setConnection(response.connection)
            setValues(response.connection.values)
            onStatus(response.message)
        } catch (caught) {
            if (caught instanceof ApiError) {
                setErrors(caught.errors)

                if (hasUnmappedConnectionErrors(caught.errors, values.protocol)) {
                    setBannerError(caught.message)
                }
            } else {
                setBannerError('Unable to save connection.')
            }
        } finally {
            setSubmitting(false)
        }
    }

    async function handleTest() {
        if (!connection) {
            return
        }

        setTesting(true)
        setTestResult(null)

        try {
            const result = await api.testConnection(connection.id)
            setTestResult(result)
        } catch (caught) {
            setTestResult({
                ok: false,
                message: caught instanceof ApiError ? caught.message : 'The connection test failed.',
            })
        } finally {
            setTesting(false)
        }
    }

    async function handleImport(data: FormData) {
        if (!connection) {
            return
        }

        const response = await api.importMetadata(connection.id, data)
        setConnection(response.connection)
        setValues(response.connection.values)
        onStatus(response.message)
    }

    async function handleDelete() {
        if (!connection) {
            return
        }

        setDeleting(true)
        setBannerError(null)

        try {
            await api.deleteConnection(connection.id)
            onNavigate('/', 'Connection deleted.')
        } catch (caught) {
            setBannerError(caught instanceof ApiError ? caught.message : 'Unable to delete connection.')
            setDeleting(false)
        }
    }

    function handleBack(event: MouseEvent<HTMLAnchorElement>) {
        if (!isPlainClick(event)) {
            return
        }

        event.preventDefault()
        onNavigate('/')
    }

    if (loading) {
        return <div className="gk-card"><p>Loading connection...</p></div>
    }

    if (!connection || !values) {
        return (
            <div className="gk-card">
                <p className="gk-banner bad" role="alert">{bannerError ?? 'Connection not found.'}</p>
                <p><a href={normalizedBase || '/'} onClick={handleBack}>Back to connections</a></p>
            </div>
        )
    }

    return (
        <>
            <h1>{connection.values.name}</h1>
            {bannerError ? <p className="gk-banner bad" role="alert">{bannerError}</p> : null}
            <div className="gk-card">
                <ConnectionForm
                    values={values}
                    errors={errors}
                    endpoints={connection.endpoints}
                    secretSet={connection.secret_set}
                    submitLabel="Save changes"
                    submitting={submitting}
                    testing={testing}
                    testResult={testResult}
                    onChange={setValues}
                    onSubmit={() => void handleSubmit()}
                    onTest={() => void handleTest()}
                />
            </div>
            {connection.values.protocol === 'saml' ? (
                <div className="gk-card">
                    <MetadataImportForm onImport={handleImport} />
                </div>
            ) : null}
            <div className="gk-card">
                <h2>Delete connection</h2>
                <p className="gk-help">Deleting this connection removes its domain bindings and linked SSO identities.</p>
                {confirmDelete ? (
                    <div className="gk-actions">
                        <button
                            type="button"
                            className="gk-button danger"
                            disabled={deleting}
                            onClick={() => void handleDelete()}
                        >
                            {deleting ? 'Deleting...' : 'Confirm delete'}
                        </button>
                        <button
                            type="button"
                            className="gk-button"
                            disabled={deleting}
                            onClick={() => setConfirmDelete(false)}
                        >
                            Cancel
                        </button>
                    </div>
                ) : (
                    <button
                        type="button"
                        className="gk-button danger"
                        onClick={() => setConfirmDelete(true)}
                    >
                        Delete connection
                    </button>
                )}
            </div>
            <p><a href={normalizedBase || '/'} onClick={handleBack}>Back to connections</a></p>
        </>
    )
}
