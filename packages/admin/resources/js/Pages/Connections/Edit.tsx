import { router, useForm, usePage } from '@inertiajs/react'
import { ConnectionForm } from '../../Components/ConnectionForm'
import { Layout } from '../../Components/Layout'
import { MetadataImportForm } from '../../Components/MetadataImportForm'
import type { ConnectionValues, Endpoints } from '../../types'

type ConnectionDetail = {
    id: string
    secret_set: boolean
    values: ConnectionValues
    endpoints: Endpoints
    actions: {
        update: string
        import: string
        test: string
        index: string
    }
}

type Shared = {
    flash?: {
        test?: { ok: boolean; message: string } | null
    }
}

export default function Edit({ connection, csrf }: { connection: ConnectionDetail; csrf: string }) {
    const form = useForm<ConnectionValues>(connection.values)
    const testResult = usePage<Shared>().props.flash?.test ?? null

    return (
        <Layout>
            <h1>{connection.values.name}</h1>
            <div className="gk-card">
                <ConnectionForm
                    values={form.data}
                    errors={form.errors}
                    endpoints={connection.endpoints}
                    secretSet={connection.secret_set}
                    submitLabel="Save changes"
                    testResult={testResult}
                    onChange={(values) => form.setData(values)}
                    onSubmit={() => form.put(connection.actions.update)}
                    onTest={() => router.post(connection.actions.test)}
                />
            </div>
            {connection.values.protocol === 'saml' ? (
                <div className="gk-card">
                    <MetadataImportForm action={connection.actions.import} csrf={csrf} />
                </div>
            ) : null}
        </Layout>
    )
}
