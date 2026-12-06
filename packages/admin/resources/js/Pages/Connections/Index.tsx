import { Link } from '@inertiajs/react'
import { Layout } from '../../Components/Layout'

type ConnectionRow = {
    id: string
    name: string
    protocol: string
    enabled: boolean
    domains: string[]
    edit_url: string
}

export default function Index({ connections, links }: { connections: ConnectionRow[]; links: { create: string } }) {
    return (
        <Layout>
            <div className="gk-row">
                <h1>Connections</h1>
                <Link className="gk-button primary" href={links.create}>New connection</Link>
            </div>
            <div className="gk-card">
                {connections.length === 0 ? <p>No connections for this tenant yet.</p> : (
                    <table className="gk-table">
                        <thead>
                            <tr>
                                <th>Name</th>
                                <th>Protocol</th>
                                <th>Domains</th>
                                <th>Enabled</th>
                            </tr>
                        </thead>
                        <tbody>
                            {connections.map((connection) => (
                                <tr key={connection.id}>
                                    <td><Link href={connection.edit_url}>{connection.name}</Link></td>
                                    <td>{connection.protocol}</td>
                                    <td>{connection.domains.join(', ')}</td>
                                    <td>{connection.enabled ? 'Yes' : 'No'}</td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                )}
            </div>
        </Layout>
    )
}
