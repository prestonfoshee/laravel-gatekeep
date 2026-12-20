import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useState } from 'react'
import { emptyConnection, type ConnectionValues } from '../types'
import { ConnectionForm } from './ConnectionForm'

const endpoints = {
    acs_url: 'https://acme.test/sso/saml/01/acs',
    sp_metadata_url: 'https://acme.test/sso/saml/01/metadata',
    oidc_callback_url: 'https://acme.test/sso/oidc/01/callback',
}

function Harness({ errors = {} }: { errors?: Record<string, string> }) {
    const [values, setValues] = useState<ConnectionValues>(emptyConnection)

    return (
        <ConnectionForm
            values={values}
            errors={errors}
            endpoints={endpoints}
            submitLabel="Save connection"
            onChange={setValues}
            onSubmit={() => undefined}
        />
    )
}

it('switches between saml and oidc and shows the urls to copy', async () => {
    const user = userEvent.setup()
    render(<Harness errors={{ name: 'Name is required' }} />)

    expect(screen.getByLabelText('Entity ID')).toBeInTheDocument()
    expect(screen.getByLabelText('ACS URL')).toHaveValue(endpoints.acs_url)
    expect(screen.getByLabelText('SP metadata URL')).toHaveValue(endpoints.sp_metadata_url)
    expect(screen.getByRole('alert')).toHaveTextContent('Name is required')
    expect(screen.queryByLabelText('Default role')).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'OIDC' }))

    expect(screen.getByLabelText('Issuer')).toBeInTheDocument()
    expect(screen.getByLabelText('Callback URL')).toHaveValue(endpoints.oidc_callback_url)
    expect(screen.queryByLabelText('Entity ID')).not.toBeInTheDocument()
})

it('updates the attribute preset', async () => {
    const user = userEvent.setup()
    render(<Harness />)

    await user.selectOptions(screen.getByLabelText('Preset'), 'okta')

    expect(screen.getByLabelText('Preset')).toHaveValue('okta')
})

it('renders validation errors for all saml, oidc, attribute map, and indexed fields', async () => {
    const user = userEvent.setup()
    render(
        <Harness
            errors={{
                'domains.0': 'Domain is invalid.',
                'saml.sp_entity_id': 'SP entity ID is too long.',
                'saml.x509_certs.0': 'Certificate is required.',
                'oidc.redirect_uri': 'Redirect URI must use HTTPS.',
                'oidc.scopes.0': 'Scope is too long.',
                'attribute_map.preset': 'Choose an attribute preset.',
                'attribute_map.email': 'Email attribute override is too long.',
                'attribute_map.first_name': 'First name override is too long.',
                'attribute_map.last_name': 'Last name override is too long.',
                'attribute_map.groups': 'Group override is too long.',
            }}
        />,
    )

    expect(screen.getByText('Domain is invalid.')).toBeInTheDocument()
    expect(screen.getByText('SP entity ID is too long.')).toBeInTheDocument()
    expect(screen.getByText('Certificate is required.')).toBeInTheDocument()
    expect(screen.getByText('Choose an attribute preset.')).toBeInTheDocument()
    expect(screen.getByText('Email attribute override is too long.')).toBeInTheDocument()
    expect(screen.getByText('First name override is too long.')).toBeInTheDocument()
    expect(screen.getByText('Last name override is too long.')).toBeInTheDocument()
    expect(screen.getByText('Group override is too long.')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'OIDC' }))

    expect(screen.getByText('Redirect URI must use HTTPS.')).toBeInTheDocument()
    expect(screen.getByText('Scope is too long.')).toBeInTheDocument()
})
