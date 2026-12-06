import { render, screen } from '@testing-library/react'
import { MetadataImportForm } from './MetadataImportForm'

it('offers a metadata file and a metadata url', () => {
    render(<MetadataImportForm action="/sso/admin/connections/01/metadata" csrf="token" />)

    expect(screen.getByLabelText('Metadata file')).toBeInTheDocument()
    expect(screen.getByLabelText('Metadata URL')).toHaveAttribute('type', 'url')
    expect(screen.getByRole('button', { name: 'Import metadata' })).toBeInTheDocument()
})
