import { useEffect, useState, type MouseEvent } from 'react'
import { ApiError, type AdminApiClient } from '../../api'
import { isPlainClick } from '../../Components/Layout'
import type { ConnectionRow } from '../../types'

type Props = {
    api: AdminApiClient
    basePath: string
    onNavigate: (subpath: string, flash?: string) => void
    onStatus: (message: string) => void
}

export default function Index({ api, basePath, onNavigate, onStatus }: Props) {
    const [connections, setConnections] = useState<ConnectionRow[]>([])
    const [loading, setLoading] = useState(true)
    const [error, setError] = useState<string | null>(null)
    const [confirmingId, setConfirmingId] = useState<string | null>(null)
    const [deletingId, setDeletingId] = useState<string | null>(null)

    const normalizedBase = basePath.replace(/\/+$/, '')

    useEffect(() => {
        let active = true
        setLoading(true)
        setError(null)

        api.listConnections()
            .then((response) => {
                if (active) {
                    setConnections(response.connections)
                }
            })
            .catch((caught: unknown) => {
                if (active) {
                    setError(caught instanceof ApiError ? caught.message : 'Unable to load connections.')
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
    }, [api])

    function handleLink(event: MouseEvent<HTMLAnchorElement>, subpath: string) {
        if (!isPlainClick(event)) {
            return
        }

        event.preventDefault()
        onNavigate(subpath)
    }

    async function handleDelete(connection: ConnectionRow) {
        setDeletingId(connection.id)
        setError(null)

        try {
            await api.deleteConnection(connection.id)
            setConnections((current) => current.filter((item) => item.id !== connection.id))
            setConfirmingId(null)
            onStatus(`Deleted ${connection.name}.`)
        } catch (caught) {
            setError(caught instanceof ApiError ? caught.message : 'Unable to delete connection.')
        } finally {
            setDeletingId(null)
        }
    }

    return (
        <>
            <div className="gk-row">
                <h1>Connections</h1>
                <a
                    className="gk-button primary"
                    href={`${normalizedBase}/connections/create`}
                    onClick={(event) => handleLink(event, '/connections/create')}
                >
                    New connection
                </a>
            </div>
            {error ? <p className="gk-banner bad" role="alert">{error}</p> : null}
            <div className="gk-card">
                {loading ? <p>Loading connections...</p> : connections.length === 0 ? <p>No connections for this tenant yet.</p> : (
                    <table className="gk-table">
                        <thead>
                            <tr>
                                <th>Name</th>
                                <th>Protocol</th>
                                <th>Domains</th>
                                <th>Enabled</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            {connections.map((connection) => (
                                <tr key={connection.id}>
                                    <td>
                                        <a
                                            href={`${normalizedBase}/connections/${encodeURIComponent(connection.id)}`}
                                            onClick={(event) => handleLink(event, `/connections/${encodeURIComponent(connection.id)}`)}
                                        >
                                            {connection.name}
                                        </a>
                                    </td>
                                    <td>{connection.protocol}</td>
                                    <td>{connection.domains.join(', ')}</td>
                                    <td>{connection.enabled ? 'Yes' : 'No'}</td>
                                    <td>
                                        {confirmingId === connection.id ? (
                                            <div className="gk-actions">
                                                <button
                                                    type="button"
                                                    className="gk-button danger"
                                                    disabled={deletingId === connection.id}
                                                    onClick={() => void handleDelete(connection)}
                                                >
                                                    {deletingId === connection.id ? 'Deleting...' : 'Confirm delete'}
                                                </button>
                                                <button
                                                    type="button"
                                                    className="gk-button"
                                                    disabled={deletingId === connection.id}
                                                    onClick={() => setConfirmingId(null)}
                                                >
                                                    Cancel
                                                </button>
                                            </div>
                                        ) : (
                                            <button
                                                type="button"
                                                className="gk-button"
                                                onClick={() => setConfirmingId(connection.id)}
                                            >
                                                Delete
                                            </button>
                                        )}
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                )}
            </div>
        </>
    )
}
