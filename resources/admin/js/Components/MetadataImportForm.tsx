import { useRef, useState, type FormEvent } from 'react'
import { ApiError } from '../api'

type Props = {
    onImport: (data: FormData) => Promise<void>
}

export function MetadataImportForm({ onImport }: Props) {
    const fileRef = useRef<HTMLInputElement | null>(null)
    const [url, setUrl] = useState('')
    const [error, setError] = useState<string | null>(null)
    const [submitting, setSubmitting] = useState(false)

    async function handleSubmit(event: FormEvent) {
        event.preventDefault()
        setError(null)

        const data = new FormData()
        const file = fileRef.current?.files?.[0]

        if (file) {
            data.append('metadata', file)
        }

        if (url.trim() !== '') {
            data.append('metadata_url', url.trim())
        }

        setSubmitting(true)

        try {
            await onImport(data)
            setUrl('')

            if (fileRef.current) {
                fileRef.current.value = ''
            }
        } catch (caught) {
            if (caught instanceof ApiError) {
                setError(caught.errors.metadata ?? caught.errors.metadata_url ?? caught.message)
            } else {
                setError('Metadata import failed.')
            }
        } finally {
            setSubmitting(false)
        }
    }

    return (
        <form onSubmit={(event) => void handleSubmit(event)}>
            <h2>Import metadata</h2>
            <p className="gk-help">Upload IdP metadata XML or fetch an HTTPS URL. This replaces the entity ID, SSO URL, and certificates.</p>
            {error ? <p className="gk-error" role="alert">{error}</p> : null}
            <div className="gk-field">
                <label htmlFor="metadata-file">Metadata file</label>
                <input ref={fileRef} id="metadata-file" name="metadata" type="file" accept=".xml,application/xml,text/xml" />
            </div>
            <div className="gk-field">
                <label htmlFor="metadata-url">Metadata URL</label>
                <input
                    id="metadata-url"
                    name="metadata_url"
                    type="url"
                    value={url}
                    placeholder="https://example.com/metadata"
                    onChange={(event) => setUrl(event.target.value)}
                />
            </div>
            <button className="gk-button" type="submit" disabled={submitting}>
                {submitting ? 'Importing...' : 'Import metadata'}
            </button>
        </form>
    )
}
