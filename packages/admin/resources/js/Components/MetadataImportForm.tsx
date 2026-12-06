type Props = {
    action: string
    csrf: string
}

export function MetadataImportForm({ action, csrf }: Props) {
    return (
        <form method="post" action={action} encType="multipart/form-data">
            <input type="hidden" name="_token" value={csrf} />
            <h2>Import metadata</h2>
            <p className="gk-help">Upload IdP metadata XML or fetch an HTTPS URL. This replaces the entity ID, SSO URL, and certificates.</p>
            <div className="gk-field">
                <label htmlFor="metadata-file">Metadata file</label>
                <input id="metadata-file" name="metadata" type="file" accept=".xml,application/xml,text/xml" />
            </div>
            <div className="gk-field">
                <label htmlFor="metadata-url">Metadata URL</label>
                <input id="metadata-url" name="metadata_url" type="url" placeholder="https://example.com/metadata" />
            </div>
            <button className="gk-button" type="submit">Import metadata</button>
        </form>
    )
}
