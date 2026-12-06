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
