import { useEffect, useState } from 'react'
import { ApiError, type AdminApiClient } from '../../api'
import { LoginAttemptLog } from '../../Components/LoginAttemptLog'
import type { Attempt } from '../../types'

type Props = {
    api: AdminApiClient
}

export default function Index({ api }: Props) {
    const [attempts, setAttempts] = useState<Attempt[]>([])
    const [loading, setLoading] = useState(true)
    const [error, setError] = useState<string | null>(null)

    useEffect(() => {
        let active = true
        setLoading(true)
        setError(null)

        api.listLoginAttempts()
            .then((response) => {
                if (active) {
                    setAttempts(response.attempts)
                }
            })
            .catch((caught: unknown) => {
                if (active) {
                    setError(caught instanceof ApiError ? caught.message : 'Unable to load login attempts.')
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

    return (
        <>
            <h1>Login attempts</h1>
            {error ? <p className="gk-banner bad" role="alert">{error}</p> : null}
            <div className="gk-card">
                {loading ? <p>Loading login attempts...</p> : <LoginAttemptLog attempts={attempts} />}
            </div>
        </>
    )
}
