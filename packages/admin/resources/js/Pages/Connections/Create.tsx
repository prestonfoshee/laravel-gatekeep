import { Link, useForm } from '@inertiajs/react'
import { ConnectionForm } from '../../Components/ConnectionForm'
import { Layout } from '../../Components/Layout'
import { emptyConnection, type ConnectionValues } from '../../types'

export default function Create({ actions }: { actions: { store: string; index: string } }) {
    const form = useForm<ConnectionValues>(emptyConnection)

    return (
        <Layout>
            <h1>New connection</h1>
            <div className="gk-card">
                <ConnectionForm
                    values={form.data}
                    errors={form.errors}
                    submitLabel="Save connection"
                    onChange={(values) => form.setData(values)}
                    onSubmit={() => form.post(actions.store)}
                />
            </div>
            <p><Link href={actions.index}>Back to connections</Link></p>
        </Layout>
    )
}
