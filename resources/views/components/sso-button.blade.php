@props([
    'connection' => null,
    'label' => 'Continue with SSO',
    'returnTo' => null,
])

@php
    use Gatekeep\Models\SsoConnection;
    use Gatekeep\Support\SafeRedirect;

    $connectionId = null;

    if ($connection instanceof SsoConnection) {
        $key = $connection->getKey();
        $connectionId = is_string($key) && $key !== '' ? $key : null;
    } elseif (is_string($connection) && $connection !== '') {
        $connectionId = $connection;
    }

    $safeReturn = is_string($returnTo) ? app(SafeRedirect::class)->sanitize($returnTo) : null;
@endphp

@if ($connectionId !== null)
    <a
        href="{{ route('gatekeep.login', array_filter([
            'connection' => $connectionId,
            'return_to' => $safeReturn,
        ])) }}"
        {{ $attributes }}
    >{{ $label }}</a>
@else
    <button type="submit" {{ $attributes }}>{{ $label }}</button>
@endif
