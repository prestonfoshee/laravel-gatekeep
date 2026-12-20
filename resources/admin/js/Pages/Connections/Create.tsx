import { useState, type MouseEvent } from 'react'
import { ApiError, type AdminApiClient } from '../../api'
import { ConnectionForm, hasUnmappedConnectionErrors } from '../../Components/ConnectionForm'
import { isPlainClick } from '../../Components/Layout'
import { emptyConnection, type ConnectionValues } from '../../types'

type Props = {
    api: AdminApiClient
    basePath: string
    onNavigate: (subpath: string, flash?: string) => void
}

export default function Create({ api, basePath, onNavigate }: Props) {
    const [values, setValues] = useState<ConnectionValues>(emptyConnection)
    const [errors, setErrors] = useState<Record<string, string>>({})
    const [bannerError, setBannerError] = useState<string | null>(null)
    const [submitting, setSubmitting] = useState(false)

    const normalizedBase = basePath.replace(/\/+$/, '')

    async function handleSubmit() {
        setSubmitting(true)
        setErrors({})
        setBannerError(null)

        try {
            const response = await api.createConnection(values)
            onNavigate(`/connections/${encodeURIComponent(response.connection.id)}`, response.message)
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

    function handleBack(event: MouseEvent<HTMLAnchorElement>) {
        if (!isPlainClick(event)) {
            return
        }

        event.preventDefault()
        onNavigate('/')
    }

    return (
        <>
            <h1>New connection</h1>
            {bannerError ? <p className="gk-banner bad" role="alert">{bannerError}</p> : null}
            <div className="gk-card">
                <ConnectionForm
                    values={values}
                    errors={errors}
                    submitLabel="Save connection"
                    submitting={submitting}
                    onChange={setValues}
                    onSubmit={() => void handleSubmit()}
                />
            </div>
            <p><a href={normalizedBase || '/'} onClick={handleBack}>Back to connections</a></p>
        </>
    )
}
