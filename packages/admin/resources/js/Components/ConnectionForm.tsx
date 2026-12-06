import type { FormEvent, ReactNode } from 'react'
import type { ConnectionValues, Endpoints } from '../types'

type Props = {
    values: ConnectionValues
    errors: Record<string, string>
    endpoints?: Endpoints | null
    secretSet?: boolean
    submitLabel: string
    onChange: (values: ConnectionValues) => void
    onSubmit: () => void
    onTest?: () => void
    testResult?: { ok: boolean; message: string } | null
}

export function ConnectionForm({
    values,
    errors,
    endpoints = null,
    secretSet = false,
    submitLabel,
    onChange,
    onSubmit,
    onTest,
    testResult = null,
}: Props) {
    function update<K extends keyof ConnectionValues>(key: K, value: ConnectionValues[K]) {
        onChange({ ...values, [key]: value })
    }

    function submit(event: FormEvent) {
        event.preventDefault()
        onSubmit()
    }

    return (
        <form onSubmit={submit}>
            {testResult ? <p className={testResult.ok ? 'gk-banner ok' : 'gk-banner bad'}>{testResult.message}</p> : null}
            <Field label="Name" id="connection-name" error={errors.name}>
                <input id="connection-name" value={values.name} onChange={(event) => update('name', event.target.value)} />
            </Field>
            <label className="gk-check">
                <input type="checkbox" checked={values.enabled} onChange={(event) => update('enabled', event.target.checked)} />
                Enabled
            </label>
            <Field label="Domains" id="connection-domains" error={errors.domains}>
                <textarea id="connection-domains" rows={3} value={values.domains} onChange={(event) => update('domains', event.target.value)} />
            </Field>
            <p className="gk-help">One email domain per line.</p>
            <div className="gk-tabs" role="group" aria-label="Protocol">
                <button type="button" aria-pressed={values.protocol === 'saml'} onClick={() => update('protocol', 'saml')}>SAML</button>
                <button type="button" aria-pressed={values.protocol === 'oidc'} onClick={() => update('protocol', 'oidc')}>OIDC</button>
            </div>
            {values.protocol === 'saml' ? (
                <SamlFields values={values} errors={errors} endpoints={endpoints} onChange={onChange} />
            ) : (
                <OidcFields values={values} errors={errors} endpoints={endpoints} secretSet={secretSet} onChange={onChange} />
            )}
            <AttributeFields values={values} onChange={onChange} />
            <ProvisioningFields values={values} errors={errors} onChange={onChange} />
            <div className="gk-row">
                <button className="gk-button primary" type="submit">{submitLabel}</button>
                {onTest ? <button className="gk-button" type="button" onClick={onTest}>Test connection</button> : null}
            </div>
        </form>
    )
}

function SamlFields({
    values,
    errors,
    endpoints,
    onChange,
}: {
    values: ConnectionValues
    errors: Record<string, string>
    endpoints: Endpoints | null
    onChange: (values: ConnectionValues) => void
}) {
    const saml = values.saml

    function update(patch: Partial<ConnectionValues['saml']>) {
        onChange({ ...values, saml: { ...saml, ...patch } })
    }

    return (
        <section>
            <h2>SAML</h2>
            <Field label="Entity ID" id="saml-entity" error={errors['saml.idp_entity_id']}>
                <input id="saml-entity" value={saml.idp_entity_id} onChange={(event) => update({ idp_entity_id: event.target.value })} />
            </Field>
            <Field label="SSO URL" id="saml-sso" error={errors['saml.sso_url']}>
                <input id="saml-sso" value={saml.sso_url} onChange={(event) => update({ sso_url: event.target.value })} />
            </Field>
            <Field label="Certificates" id="saml-certs" error={errors['saml.x509_certs']}>
                <textarea id="saml-certs" rows={6} value={saml.x509_certs} onChange={(event) => update({ x509_certs: event.target.value })} />
            </Field>
            <Field label="Metadata URL" id="saml-metadata-url" error={errors['saml.metadata_url']}>
                <input id="saml-metadata-url" value={saml.metadata_url} onChange={(event) => update({ metadata_url: event.target.value })} />
            </Field>
            <p className="gk-help">Leave the entity ID, SSO URL, and certificate empty to import this URL on save. When those fields are filled, the URL is stored for scheduled refresh.</p>
            <Field label="SP entity ID" id="saml-sp-entity">
                <input id="saml-sp-entity" value={saml.sp_entity_id} onChange={(event) => update({ sp_entity_id: event.target.value })} />
            </Field>
            <label className="gk-check">
                <input type="checkbox" checked={saml.allow_idp_initiated} onChange={(event) => update({ allow_idp_initiated: event.target.checked })} />
                Allow IdP-initiated login
            </label>
            {endpoints ? (
                <>
                    <CopyField label="ACS URL" id="acs-url" value={endpoints.acs_url} />
                    <CopyField label="SP metadata URL" id="sp-metadata-url" value={endpoints.sp_metadata_url} />
                </>
            ) : null}
        </section>
    )
}

function OidcFields({
    values,
    errors,
    endpoints,
    secretSet,
    onChange,
}: {
    values: ConnectionValues
    errors: Record<string, string>
    endpoints: Endpoints | null
    secretSet: boolean
    onChange: (values: ConnectionValues) => void
}) {
    const oidc = values.oidc

    function update(patch: Partial<ConnectionValues['oidc']>) {
        onChange({ ...values, oidc: { ...oidc, ...patch } })
    }

    return (
        <section>
            <h2>OIDC</h2>
            <Field label="Issuer" id="oidc-issuer" error={errors['oidc.issuer']}>
                <input id="oidc-issuer" value={oidc.issuer} onChange={(event) => update({ issuer: event.target.value })} />
            </Field>
            <Field label="Client ID" id="oidc-client" error={errors['oidc.client_id']}>
                <input id="oidc-client" value={oidc.client_id} onChange={(event) => update({ client_id: event.target.value })} />
            </Field>
            <Field label="Client secret" id="oidc-secret" error={errors['oidc.client_secret']}>
                <input id="oidc-secret" type="password" value={oidc.client_secret} autoComplete="new-password" onChange={(event) => update({ client_secret: event.target.value })} />
            </Field>
            {secretSet ? <p className="gk-help">Leave the secret blank to keep the current one.</p> : null}
            <Field label="Redirect URI" id="oidc-redirect">
                <input id="oidc-redirect" value={oidc.redirect_uri} onChange={(event) => update({ redirect_uri: event.target.value })} />
            </Field>
            <Field label="Scopes" id="oidc-scopes">
                <input id="oidc-scopes" value={oidc.scopes} onChange={(event) => update({ scopes: event.target.value })} />
            </Field>
            {endpoints ? <CopyField label="Callback URL" id="oidc-callback" value={endpoints.oidc_callback_url} /> : null}
        </section>
    )
}

function AttributeFields({ values, onChange }: { values: ConnectionValues; onChange: (values: ConnectionValues) => void }) {
    const map = values.attribute_map

    function update(patch: Partial<ConnectionValues['attribute_map']>) {
        onChange({ ...values, attribute_map: { ...map, ...patch } })
    }

    return (
        <section>
            <h2>Attribute map</h2>
            <Field label="Preset" id="attribute-preset">
                <select id="attribute-preset" value={map.preset} onChange={(event) => update({ preset: event.target.value as ConnectionValues['attribute_map']['preset'] })}>
                    <option value="generic">Generic</option>
                    <option value="okta">Okta</option>
                    <option value="entra">Entra</option>
                    <option value="google">Google</option>
                </select>
            </Field>
            <Field label="Email attributes" id="attribute-email">
                <input id="attribute-email" value={map.email} onChange={(event) => update({ email: event.target.value })} />
            </Field>
            <Field label="First name attributes" id="attribute-first">
                <input id="attribute-first" value={map.first_name} onChange={(event) => update({ first_name: event.target.value })} />
            </Field>
            <Field label="Last name attributes" id="attribute-last">
                <input id="attribute-last" value={map.last_name} onChange={(event) => update({ last_name: event.target.value })} />
            </Field>
            <Field label="Group attributes" id="attribute-groups">
                <input id="attribute-groups" value={map.groups} onChange={(event) => update({ groups: event.target.value })} />
            </Field>
            <p className="gk-help">Overrides are optional. Separate names with commas or new lines. Blank fields use the preset.</p>
        </section>
    )
}

function ProvisioningFields({
    values,
    errors,
    onChange,
}: {
    values: ConnectionValues
    errors: Record<string, string>
    onChange: (values: ConnectionValues) => void
}) {
    const provisioning = values.provisioning

    function update(patch: Partial<ConnectionValues['provisioning']>) {
        onChange({ ...values, provisioning: { ...provisioning, ...patch } })
    }

    return (
        <section>
            <h2>Provisioning</h2>
            <label className="gk-check">
                <input type="checkbox" checked={provisioning.jit} onChange={(event) => update({ jit: event.target.checked })} />
                Create users on first login
            </label>
            <label className="gk-check">
                <input type="checkbox" checked={provisioning.update_on_login} onChange={(event) => update({ update_on_login: event.target.checked })} />
                Update names on login
            </label>
            <label className="gk-check">
                <input type="checkbox" checked={provisioning.enforce_sso} onChange={(event) => update({ enforce_sso: event.target.checked })} />
                Require SSO for these domains
            </label>
            <Field label="Default role" id="default-role">
                <input id="default-role" value={provisioning.default_role} onChange={(event) => update({ default_role: event.target.value })} />
            </Field>
            <Field label="Allowed domains" id="allowed-domains" error={errors['provisioning.allowed_domains']}>
                <input id="allowed-domains" value={provisioning.allowed_domains} onChange={(event) => update({ allowed_domains: event.target.value })} />
            </Field>
        </section>
    )
}

function CopyField({ label, id, value }: { label: string; id: string; value: string }) {
    async function copy() {
        if (navigator.clipboard) {
            await navigator.clipboard.writeText(value)
        }
    }

    return (
        <Field label={label} id={id}>
            <div className="gk-row">
                <input id={id} readOnly value={value} />
                <button type="button" className="gk-button" onClick={() => void copy()}>Copy {label}</button>
            </div>
        </Field>
    )
}

function Field({
    label,
    id,
    error,
    children,
}: {
    label: string
    id: string
    error?: string
    children: ReactNode
}) {
    return (
        <div className="gk-field">
            <label htmlFor={id}>{label}</label>
            {children}
            {error ? <p className="gk-error" role="alert">{error}</p> : null}
        </div>
    )
}
