import { render, screen } from '@testing-library/react'
import { LoginAttemptLog } from './LoginAttemptLog'

it('shows an empty login attempt log', () => {
    render(<LoginAttemptLog attempts={[]} />)

    expect(screen.getByText('No login attempts yet.')).toBeInTheDocument()
})

it('shows a failed attempt for the connection', () => {
    render(
        <LoginAttemptLog
            attempts={[{
                id: 4,
                connection: 'Acme Okta',
                status: 'failed',
                error_code: 'invalid_signature',
                ip: '203.0.113.10',
                created_at: '2026-01-01T00:00:00+00:00',
            }]}
        />,
    )

    expect(screen.getByText('Acme Okta')).toBeInTheDocument()
    expect(screen.getByText('invalid_signature')).toBeInTheDocument()
    expect(screen.queryByText('No login attempts yet.')).not.toBeInTheDocument()
})
