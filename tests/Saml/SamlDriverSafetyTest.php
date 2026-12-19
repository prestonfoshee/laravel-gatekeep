<?php

declare(strict_types=1);

use Gatekeep\Exceptions\AudienceMismatch;
use Gatekeep\Exceptions\DestinationMismatch;
use Gatekeep\Exceptions\ExpiredAssertion;
use Gatekeep\Exceptions\InResponseToMismatch;
use Gatekeep\Exceptions\InvalidSignature;
use Gatekeep\Exceptions\IssuerMismatch;
use Gatekeep\Saml\SamlDriver;
use Gatekeep\Saml\SamlErrorMapper;
use Gatekeep\Saml\SamlSession;
use Gatekeep\Tests\Support\SamlResponseFactory;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\URL;
use OneLogin\Saml2\ValidationError;

beforeEach(function () {
    config()->set('app.url', 'http://localhost');
    URL::forceRootUrl('http://localhost');
});

it('restores $_POST and $_SERVER after a successful saml callback', function () {
    $connection = samlConnection();
    $requestId = '_req-success-1';
    session()->put(SamlSession::requestId($connection->id), $requestId);

    $xml = SamlResponseFactory::xml(samlAssertionOptions($connection, $requestId));
    $request = Request::create(route('gatekeep.saml.acs', $connection), 'POST', [
        'SAMLResponse' => base64_encode($xml),
        'RelayState' => '/account',
    ]);

    $originalPost = $_POST;
    $originalServer = $_SERVER;

    try {
        $_POST = ['existing_field' => 'keep-value'];
        $_SERVER['HTTP_HOST'] = 'prior.example.test:8443';
        $_SERVER['SERVER_NAME'] = 'prior.example.test';
        $_SERVER['SERVER_PORT'] = '8443';
        $_SERVER['REQUEST_URI'] = '/prior-path';
        unset($_SERVER['HTTPS'], $_SERVER['QUERY_STRING']);

        $user = app(SamlDriver::class)->handleCallback($connection, $request);

        expect($user->email)->toBe('alice@acme.com')
            ->and($_POST)->toBe(['existing_field' => 'keep-value'])
            ->and(array_key_exists('SAMLResponse', $_POST))->toBeFalse()
            ->and(array_key_exists('RelayState', $_POST))->toBeFalse()
            ->and($_SERVER['HTTP_HOST'] ?? null)->toBe('prior.example.test:8443')
            ->and($_SERVER['SERVER_NAME'] ?? null)->toBe('prior.example.test')
            ->and($_SERVER['SERVER_PORT'] ?? null)->toBe('8443')
            ->and($_SERVER['REQUEST_URI'] ?? null)->toBe('/prior-path')
            ->and(array_key_exists('HTTPS', $_SERVER))->toBeFalse()
            ->and(array_key_exists('QUERY_STRING', $_SERVER))->toBeFalse();
    } finally {
        $_POST = $originalPost;
        $_SERVER = $originalServer;
    }
});

it('restores $_POST and $_SERVER after a failed saml callback', function () {
    $connection = samlConnection();
    $requestId = '_req-failure-1';
    session()->put(SamlSession::requestId($connection->id), $requestId);

    $xml = SamlResponseFactory::xml(samlAssertionOptions($connection, $requestId, [
        'tamperNameId' => 'mallory@evil.test',
    ]));
    $request = Request::create(route('gatekeep.saml.acs', $connection), 'POST', [
        'SAMLResponse' => base64_encode($xml),
        'RelayState' => '/account',
    ]);

    $originalPost = $_POST;
    $originalServer = $_SERVER;

    try {
        $_POST = ['existing_field' => 'keep-value'];
        $_SERVER['HTTP_HOST'] = 'prior.example.test:8443';
        $_SERVER['SERVER_NAME'] = 'prior.example.test';
        $_SERVER['SERVER_PORT'] = '8443';
        $_SERVER['HTTPS'] = 'on';
        $_SERVER['QUERY_STRING'] = 'foo=bar';
        unset($_SERVER['REQUEST_URI']);

        expect(fn () => app(SamlDriver::class)->handleCallback($connection, $request))
            ->toThrow(InvalidSignature::class);

        expect($_POST)->toBe(['existing_field' => 'keep-value'])
            ->and(array_key_exists('SAMLResponse', $_POST))->toBeFalse()
            ->and(array_key_exists('RelayState', $_POST))->toBeFalse()
            ->and($_SERVER['HTTP_HOST'] ?? null)->toBe('prior.example.test:8443')
            ->and($_SERVER['SERVER_NAME'] ?? null)->toBe('prior.example.test')
            ->and($_SERVER['SERVER_PORT'] ?? null)->toBe('8443')
            ->and($_SERVER['HTTPS'] ?? null)->toBe('on')
            ->and($_SERVER['QUERY_STRING'] ?? null)->toBe('foo=bar')
            ->and(array_key_exists('REQUEST_URI', $_SERVER))->toBeFalse();
    } finally {
        $_POST = $originalPost;
        $_SERVER = $originalServer;
    }
});

it('rejects missing, empty, or non-string SAMLResponse without mutating globals', function (array $payload) {
    $connection = samlConnection();
    session()->put(SamlSession::requestId($connection->id), '_req-missing-payload');

    $request = Request::create(route('gatekeep.saml.acs', $connection), 'POST', $payload);

    $originalPost = $_POST;
    $originalServer = $_SERVER;

    try {
        $_POST = ['existing_field' => 'untouched'];
        $_SERVER['HTTP_HOST'] = 'prior.example.test';
        $_SERVER['REQUEST_URI'] = '/untouched';
        unset($_SERVER['QUERY_STRING']);

        expect(fn () => app(SamlDriver::class)->handleCallback($connection, $request))
            ->toThrow(InvalidSignature::class);

        expect($_POST)->toBe(['existing_field' => 'untouched'])
            ->and($_SERVER['HTTP_HOST'] ?? null)->toBe('prior.example.test')
            ->and($_SERVER['REQUEST_URI'] ?? null)->toBe('/untouched')
            ->and(array_key_exists('QUERY_STRING', $_SERVER))->toBeFalse();
    } finally {
        $_POST = $originalPost;
        $_SERVER = $originalServer;
    }
})->with([
    'missing SAMLResponse' => [[]],
    'empty SAMLResponse' => [['SAMLResponse' => '']],
    'array SAMLResponse' => [['SAMLResponse' => ['not-a-string']]],
]);

it('maps destination validation error codes to DestinationMismatch', function (int $code) {
    $mapped = app(SamlErrorMapper::class)->map(new ValidationError('Destination error.', $code));

    expect($mapped)->toBeInstanceOf(DestinationMismatch::class);
})->with([
    'wrong subject confirmation' => ValidationError::WRONG_SUBJECTCONFIRMATION,
    'wrong destination' => ValidationError::WRONG_DESTINATION,
    'empty destination' => ValidationError::EMPTY_DESTINATION,
]);

it('maps MISSING_DESTINATION to DestinationMismatch when defined by php-saml', function () {
    if (! defined(ValidationError::class.'::MISSING_DESTINATION')) {
        expect(true)->toBeTrue();

        return;
    }

    /** @var int $code */
    $code = constant(ValidationError::class.'::MISSING_DESTINATION');
    $mapped = app(SamlErrorMapper::class)->map(new ValidationError('Missing destination.', $code));

    expect($mapped)->toBeInstanceOf(DestinationMismatch::class);
});

it('maps issuer validation error codes to IssuerMismatch', function (int $code) {
    $mapped = app(SamlErrorMapper::class)->map(new ValidationError('Issuer error.', $code));

    expect($mapped)->toBeInstanceOf(IssuerMismatch::class);
})->with([
    'multiple issuers in response' => ValidationError::ISSUER_MULTIPLE_IN_RESPONSE,
    'issuer not found in assertion' => ValidationError::ISSUER_NOT_FOUND_IN_ASSERTION,
    'wrong issuer' => ValidationError::WRONG_ISSUER,
]);

it('maps signature validation error codes to InvalidSignature', function (int $code) {
    $mapped = app(SamlErrorMapper::class)->map(new ValidationError('Validation failure.', $code));

    expect($mapped)->toBeInstanceOf(InvalidSignature::class);
})->with([
    'invalid signature' => ValidationError::INVALID_SIGNATURE,
    'no signature found' => ValidationError::NO_SIGNATURE_FOUND,
    'wrong signed element' => ValidationError::WRONG_SIGNED_ELEMENT,
    'wrong number of assertions' => ValidationError::WRONG_NUMBER_OF_ASSERTIONS,
    'no signed message' => ValidationError::NO_SIGNED_MESSAGE,
    'no signed assertion' => ValidationError::NO_SIGNED_ASSERTION,
    'unexpected reference' => ValidationError::UNEXPECTED_REFERENCE,
]);

it('maps signature and doctype fallback messages to InvalidSignature', function (Throwable $exception) {
    $mapped = app(SamlErrorMapper::class)->map($exception);

    expect($mapped)->toBeInstanceOf(InvalidSignature::class);
})->with([
    'runtime exception containing Signature' => fn (): Throwable => new RuntimeException('Signature validation failed.'),
    'runtime exception containing Reference validation failed' => fn (): Throwable => new RuntimeException('Reference validation failed for assertion.'),
    'runtime exception containing DOCTYPE' => fn (): Throwable => new RuntimeException('Detected use of DOCTYPE/ENTITY in XML.'),
    'unmapped validation error containing Signature' => fn (): Throwable => new ValidationError('Signature element missing.', ValidationError::INVALID_XML_FORMAT),
    'unmapped validation error containing Reference validation failed' => fn (): Throwable => new ValidationError('Reference validation failed.', ValidationError::INVALID_XML_FORMAT),
    'unmapped validation error containing DOCTYPE' => fn (): Throwable => new ValidationError('DOCTYPE is forbidden.', ValidationError::INVALID_XML_FORMAT),
]);

it('maps audience, in-response-to, and expiry validation error codes', function (int $code, string $expectedClass) {
    $mapped = app(SamlErrorMapper::class)->map(new ValidationError('Validation error.', $code));

    expect($mapped)->toBeInstanceOf($expectedClass);
})->with([
    'wrong audience' => [ValidationError::WRONG_AUDIENCE, AudienceMismatch::class],
    'wrong in-response-to' => [ValidationError::WRONG_INRESPONSETO, InResponseToMismatch::class],
    'assertion too early' => [ValidationError::ASSERTION_TOO_EARLY, ExpiredAssertion::class],
    'session expired' => [ValidationError::SESSION_EXPIRED, ExpiredAssertion::class],
    'response expired' => [ValidationError::RESPONSE_EXPIRED, ExpiredAssertion::class],
]);
