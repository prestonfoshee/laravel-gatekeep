@props([
    'returnTo' => null,
    'label' => 'Continue with SSO',
])

@php
    use Gatekeep\Support\SafeRedirect;

    $safeReturn = is_string($returnTo) ? app(SafeRedirect::class)->sanitize($returnTo) : null;
@endphp

<form method="POST" action="{{ route('gatekeep.discover') }}" {{ $attributes }}>
    @csrf
    <label for="gatekeep-email">Work email</label>
    <input id="gatekeep-email" type="email" name="email" value="{{ old('email') }}" autocomplete="username" required>
    @if (is_string($safeReturn) && $safeReturn !== '')
        <input type="hidden" name="return_to" value="{{ $safeReturn }}">
    @endif
    <x-gatekeep::sso-button :label="$label" />
</form>
