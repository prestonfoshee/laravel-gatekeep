<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Http\Requests\Concerns;

use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Support\Facades\Gate;

/**
 * @phpstan-require-extends FormRequest
 */
trait AuthorizesSso
{
    public function authorize(): bool
    {
        $tenant = $this->attributes->get('gatekeep_tenant');

        return is_string($tenant) && $tenant !== '' && Gate::allows('manageSso', $tenant);
    }
}
