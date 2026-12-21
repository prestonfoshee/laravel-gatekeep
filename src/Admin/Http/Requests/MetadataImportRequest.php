<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Http\Requests;

use Gatekeep\Admin\Http\Requests\Concerns\AuthorizesSso;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Validator;

final class MetadataImportRequest extends FormRequest
{
    use AuthorizesSso;

    /**
     * @return array<string, mixed>
     */
    public function rules(): array
    {
        return [
            'metadata' => ['nullable', 'file'],
            'metadata_url' => ['nullable', 'string', 'max:2048'],
        ];
    }

    public function withValidator(mixed $validator): void
    {
        if (! $validator instanceof Validator) {
            return;
        }

        $validator->after(function (Validator $validator): void {
            $url = $this->input('metadata_url');
            $hasUrl = is_string($url) && trim($url) !== '';

            if ($this->file('metadata') === null && ! $hasUrl) {
                $validator->errors()->add('metadata', 'Upload metadata XML or provide an HTTPS metadata URL.');
            }
        });
    }
}
