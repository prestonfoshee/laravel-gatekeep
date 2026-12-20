<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Support;

final class AdminAssets
{
    public function __construct(private readonly ?string $directory = null) {}

    /**
     * @return array{script: string|null, styles: list<string>}
     */
    public function entry(): array
    {
        $manifest = $this->manifest();
        $record = $this->record($manifest);

        if ($record === null) {
            return [
                'script' => null,
                'styles' => [],
            ];
        }

        $styles = [];
        $css = $record['css'] ?? null;

        if (is_array($css)) {
            foreach ($css as $file) {
                if (is_string($file) && $file !== '') {
                    $styles[] = $this->url($file);
                }
            }
        }

        $script = $record['file'] ?? null;

        return [
            'script' => is_string($script) && $script !== '' ? $this->url($script) : null,
            'styles' => $styles,
        ];
    }

    public function file(string $path): ?string
    {
        if (
            $path === ''
            || str_contains($path, "\0")
            || str_contains($path, '..')
            || str_contains($path, '\\')
            || str_starts_with($path, '/')
        ) {
            return null;
        }

        foreach (explode('/', $path) as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') {
                return null;
            }
        }

        $root = realpath($this->directory());

        if ($root === false) {
            return null;
        }

        $candidate = realpath($root.DIRECTORY_SEPARATOR.$path);

        if ($candidate === false || ! is_file($candidate)) {
            return null;
        }

        if (! str_starts_with($candidate, $root.DIRECTORY_SEPARATOR)) {
            return null;
        }

        return $candidate;
    }

    public function contentType(string $path): string
    {
        return match (strtolower(pathinfo($path, PATHINFO_EXTENSION))) {
            'css' => 'text/css; charset=UTF-8',
            'js' => 'text/javascript; charset=UTF-8',
            'json', 'map' => 'application/json',
            'svg' => 'image/svg+xml',
            'woff' => 'font/woff',
            'woff2' => 'font/woff2',
            default => 'application/octet-stream',
        };
    }

    /**
     * @return array<string, mixed>
     */
    private function manifest(): array
    {
        foreach (['/manifest.json', '/.vite/manifest.json'] as $suffix) {
            $path = $this->directory().$suffix;

            if (! is_file($path)) {
                continue;
            }

            $contents = file_get_contents($path);
            $decoded = is_string($contents) ? json_decode($contents, true) : null;

            if (is_array($decoded)) {
                $manifest = [];

                foreach ($decoded as $key => $value) {
                    if (is_string($key)) {
                        $manifest[$key] = $value;
                    }
                }

                return $manifest;
            }
        }

        return [];
    }

    /**
     * @param  array<string, mixed>  $manifest
     * @return array<string, mixed>|null
     */
    private function record(array $manifest): ?array
    {
        $preferred = $manifest['js/app.tsx'] ?? null;

        if (is_array($preferred)) {
            return $this->stringKeyed($preferred);
        }

        foreach ($manifest as $value) {
            if (! is_array($value) || ($value['isEntry'] ?? null) !== true) {
                continue;
            }

            return $this->stringKeyed($value);
        }

        return null;
    }

    /**
     * @param  array<mixed>  $value
     * @return array<string, mixed>
     */
    private function stringKeyed(array $value): array
    {
        $record = [];

        foreach ($value as $key => $item) {
            if (is_string($key)) {
                $record[$key] = $item;
            }
        }

        return $record;
    }

    private function url(string $path): string
    {
        $prefix = config('gatekeep.admin.route_prefix', 'sso/admin');
        $prefix = is_string($prefix) ? trim($prefix, '/') : 'sso/admin';

        return url($prefix.'/assets/'.ltrim($path, '/'));
    }

    private function directory(): string
    {
        return $this->directory ?? dirname(__DIR__, 3).'/resources/dist/admin';
    }
}
