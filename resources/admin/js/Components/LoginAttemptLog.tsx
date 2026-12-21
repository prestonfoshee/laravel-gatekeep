import type { Attempt } from '../types'

export function LoginAttemptLog({ attempts }: { attempts: Attempt[] }) {
    if (attempts.length === 0) {
        return <p>No login attempts yet.</p>
    }

    return (
        <table className="gk-table">
            <thead>
                <tr>
                    <th>Connection</th>
                    <th>Status</th>
                    <th>Error</th>
                    <th>IP</th>
                    <th>When</th>
                </tr>
            </thead>
            <tbody>
                {attempts.map((attempt) => (
                    <tr key={attempt.id}>
                        <td>{attempt.connection}</td>
                        <td>{attempt.status}</td>
                        <td>{attempt.error_code ?? ''}</td>
                        <td>{attempt.ip ?? ''}</td>
                        <td>{attempt.created_at ?? ''}</td>
                    </tr>
                ))}
            </tbody>
        </table>
    )
}
