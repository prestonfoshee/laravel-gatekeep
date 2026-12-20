export type AdminConfig = {
    tenant: string
    basePath: string
    apiBase: string
}

export type ProtocolName = 'saml' | 'oidc'

export type AttributePreset = 'okta' | 'entra' | 'google' | 'generic'

export type ConnectionRow = {
    id: string
    name: string
    protocol: ProtocolName
    enabled: boolean
    domains: string[]
}

export type ConnectionValues = {
    name: string
    enabled: boolean
    protocol: ProtocolName
    domains: string
    attribute_map: {
        preset: AttributePreset
        email: string
        first_name: string
        last_name: string
        groups: string
    }
    provisioning: {
        jit: boolean
        update_on_login: boolean
        enforce_sso: boolean
        allowed_domains: string
    }
    saml: {
        idp_entity_id: string
        sso_url: string
        x509_certs: string
        allow_idp_initiated: boolean
        sp_entity_id: string
        metadata_url: string
    }
    oidc: {
        issuer: string
        client_id: string
        client_secret: string
        redirect_uri: string
        scopes: string
    }
}

export type Endpoints = {
    acs_url: string
    sp_metadata_url: string
    oidc_callback_url: string
}

export type ConnectionDetail = {
    id: string
    secret_set: boolean
    values: ConnectionValues
    endpoints: Endpoints
}

export type ConnectionTestResult = {
    ok: boolean
    message: string
}

export type Attempt = {
    id: number
    connection: string
    status: string
    error_code: string | null
    ip: string | null
    created_at: string | null
}

export const emptyConnection: ConnectionValues = {
    name: '',
    enabled: true,
    protocol: 'saml',
    domains: '',
    attribute_map: {
        preset: 'generic',
        email: '',
        first_name: '',
        last_name: '',
        groups: '',
    },
    provisioning: {
        jit: true,
        update_on_login: true,
        enforce_sso: false,
        allowed_domains: '',
    },
    saml: {
        idp_entity_id: '',
        sso_url: '',
        x509_certs: '',
        allow_idp_initiated: false,
        sp_entity_id: '',
        metadata_url: '',
    },
    oidc: {
        issuer: '',
        client_id: '',
        client_secret: '',
        redirect_uri: '',
        scopes: 'openid email profile',
    },
}
