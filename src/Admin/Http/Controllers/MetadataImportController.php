<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Http\Controllers;

use Gatekeep\Admin\Http\Requests\MetadataImportRequest;
use Gatekeep\Admin\Support\ConnectionPresenter;
use Gatekeep\Admin\Support\TenantContext;
use Gatekeep\Enums\Protocol;
use Gatekeep\Exceptions\MetadataImportException;
use Gatekeep\Exceptions\SsoException;
use Gatekeep\Metadata\MetadataImporter;
use Gatekeep\Support\OutboundUrlGuard;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\UploadedFile;
use Illuminate\Validation\ValidationException;

final class MetadataImportController
{
    public function __construct(
        private readonly TenantContext $tenants,
        private readonly MetadataImporter $metadata,
        private readonly OutboundUrlGuard $urls,
        private readonly ConnectionPresenter $presenter,
    ) {}

    public function store(MetadataImportRequest $request, string $connection): JsonResponse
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

                if ($metadataUrl !== null) {
                    $this->assertAllowedMetadataUrl($metadataUrl);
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

        return response()->json([
            'tenant' => $this->tenants->id($request),
            'message' => 'Metadata imported.',
            'connection' => $this->presenter->detail($model->refresh()),
        ]);
    }

    private function assertAllowedMetadataUrl(string $url): void
    {
        try {
            $this->urls->assertAllowed($url);
        } catch (SsoException $exception) {
            throw new MetadataImportException('The metadata URL is not allowed.', 0, $exception);
        }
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
