<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Http\Controllers;

use Gatekeep\Admin\Http\Requests\MetadataImportRequest;
use Gatekeep\Admin\Support\TenantContext;
use Gatekeep\Enums\Protocol;
use Gatekeep\Exceptions\MetadataImportException;
use Gatekeep\Metadata\MetadataImporter;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\UploadedFile;
use Illuminate\Validation\ValidationException;

final class MetadataImportController
{
    public function __construct(
        private readonly TenantContext $tenants,
        private readonly MetadataImporter $metadata,
    ) {}

    public function store(MetadataImportRequest $request, string $connection): RedirectResponse
    {
        $model = $this->tenants->connection($request, $connection);

        if ($model->protocol !== Protocol::Saml) {
            throw ValidationException::withMessages([
                'metadata' => 'Metadata import is only available for SAML connections.',
            ]);
        }

        try {
            $file = $request->file('metadata');
            $url = $request->input('metadata_url');
            $metadataUrl = is_string($url) && trim($url) !== '' ? trim($url) : null;

            if ($file instanceof UploadedFile) {
                $this->guardSize($file);
                $xml = $file->get();

                if (! is_string($xml) || $xml === '') {
                    throw new MetadataImportException('The identity provider metadata could not be imported.');
                }

                $this->metadata->apply($model, $this->metadata->fromXml($xml), $metadataUrl);
            } elseif ($metadataUrl !== null) {
                $this->metadata->importFromUrl($model, $metadataUrl);
            }
        } catch (MetadataImportException $exception) {
            throw ValidationException::withMessages([
                'metadata' => $exception->getMessage(),
            ]);
        }

        return redirect()
            ->route('gatekeep.admin.connections.edit', $model)
            ->with('status', 'Metadata imported.');
    }

    private function guardSize(UploadedFile $file): void
    {
        $configured = config('gatekeep.metadata.max_bytes', 262144);
        $max = is_numeric($configured) ? (int) $configured : 262144;
        $size = $file->getSize();

        if ($size !== false && $size > max(1, $max)) {
            throw new MetadataImportException('The identity provider metadata is too large.');
        }
    }
}
