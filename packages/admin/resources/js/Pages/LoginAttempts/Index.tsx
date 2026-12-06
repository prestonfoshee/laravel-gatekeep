import { LoginAttemptLog } from '../../Components/LoginAttemptLog'
import { Layout } from '../../Components/Layout'
import type { Attempt } from '../../types'

export default function Index({ attempts }: { attempts: Attempt[] }) {
    return (
        <Layout>
            <h1>Login attempts</h1>
            <div className="gk-card">
                <LoginAttemptLog attempts={attempts} />
            </div>
        </Layout>
    )
}
