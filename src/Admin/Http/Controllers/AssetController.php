<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Http\Controllers;

use Gatekeep\Admin\Support\AdminAssets;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\BinaryFileResponse;

final class AssetController
{
    public function __construct(private readonly AdminAssets $assets) {}

    public function show(Request $request, string $path): BinaryFileResponse
    {
        $file = $this->assets->file($path);

        if ($file === null) {
            abort(404);
        }

        return response()->file($file, [
            'Content-Type' => $this->assets->contentType($path),
            'X-Content-Type-Options' => 'nosniff',
        ]);
    }
}
