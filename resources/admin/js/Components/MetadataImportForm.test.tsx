import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import { ApiError } from '../api'
import { MetadataImportForm } from './MetadataImportForm'

it('offers a metadata file and a metadata url and submits FormData', async () => {
    const user = userEvent.setup()
    const onImport = vi.fn().mockResolvedValue(undefined)

    render(<MetadataImportForm onImport={onImport} />)

    expect(screen.getByLabelText('Metadata file')).toBeInTheDocument()
    expect(screen.getByLabelText('Metadata URL')).toHaveAttribute('type', 'url')

    await user.type(screen.getByLabelText('Metadata URL'), 'https://idp.acme.test/metadata')
    await user.click(screen.getByRole('button', { name: 'Import metadata' }))

    expect(onImport).toHaveBeenCalledTimes(1)
    const sent = onImport.mock.calls[0][0] as FormData
    expect(sent.get('metadata_url')).toBe('https://idp.acme.test/metadata')
    expect(screen.getByLabelText('Metadata URL')).toHaveValue('')
})

it('displays validation errors returned by metadata import', async () => {
    const user = userEvent.setup()
    const onImport = vi.fn().mockRejectedValue(new ApiError(422, 'Invalid metadata', {
        metadata: 'The identity provider metadata is too large.',
    }))

    render(<MetadataImportForm onImport={onImport} />)

    await user.click(screen.getByRole('button', { name: 'Import metadata' }))

    expect(await screen.findByRole('alert')).toHaveTextContent('The identity provider metadata is too large.')
})
