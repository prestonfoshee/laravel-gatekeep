<?php

declare(strict_types=1);

use Gatekeep\Exceptions\ExpiredAssertion;
use Gatekeep\Exceptions\SsoException;
use Gatekeep\Saml\SamlErrorMapper;
use OneLogin\Saml2\ValidationError;

it('maps an expired assertion code', function () {
    $mapped = app(SamlErrorMapper::class)->map(new ValidationError(
        'The assertion is expired.',
        ValidationError::ASSERTION_EXPIRED,
    ));

    expect($mapped)->toBeInstanceOf(ExpiredAssertion::class);
});

it('maps an unrecognized toolkit error to the base sso exception', function () {
    $mapped = app(SamlErrorMapper::class)->map(new RuntimeException('The clock is wrong.'));

    expect($mapped)->toBeInstanceOf(SsoException::class)
        ->and($mapped::class)->toBe(SsoException::class);
});
