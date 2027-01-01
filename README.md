# zantotp

`zantotp` is a PHP library implementing RFC 6238 Time-based One-Time Passwords (TOTP) for authenticator-app two-factor authentication. Use it in PHP applications that enroll users with authenticator apps and verify one-time codes. It supports SHA-1, SHA-256 (default), and SHA-512, configurable code lengths and time steps, clock-drift tolerance during verification, Base32 secret generation, `otpauth://` provisioning URIs, and inline SVG QR codes.

## Installation

```sh
composer require zanhosting/zantotp
```

ZanHosting's PHP libraries are released together under one version number, and libraries that use each other must have the same version. Update them all at once, because Composer can leave a library unchanged when you name only that one:

```sh
composer update "zanhosting/*"
```

Versions follow [Calendar Versioning](https://calver.org) as year, month, and count: `2026.12.0` is the first version of December 2026. Code that works with one version keeps working with every later version of the same year, unless a security fix makes a change unavoidable. Anything marked `@internal` can change in any version.

Requires PHP 8.5 or newer with the `hash` extension.

## Usage

### Generating and verifying codes

```php
use ZanHosting\ZanTotp\ZanTotp;
use ZanHosting\ZanTotp\_enum\TotpAlgorithm;

$totp = new ZanTotp(
    algorithm: TotpAlgorithm::SHA256,
    codeLength: 6,
    timeStep: 30,
);

$secret = $totp->generateSecret();
$code = $totp->generateCode(secret: $secret);
$valid = $totp->verifyCode(code: $code, secret: $secret, toleranceSteps: 1);
```

`generateCode()` also accepts an optional `timestamp` (a Unix timestamp in seconds, defaulting to the current time) so you can check a code at a specific moment, and `base32Input` (`true` by default when `$secret` is a Base32 string; pass `false` for raw bytes). `verifyCode()` and `getProvisioningUri()` accept the same `base32Input` parameter.

`verifyCode()` keeps no record of the codes it accepts, so the same code passes again until its time is over. Your application must reject a code that was already used: for example, remember each accepted code for that user, and reject it for as long as `verifyCode()` would accept it. Limit the number of wrong codes per user as well, because a six-digit code can be guessed with enough tries.

### Building a provisioning URI and QR code

```php
$uri = $totp->getProvisioningUri(
    secret: $secret,
    accountName: 'alice@example.com',
    issuer: 'Example App',
);

$svg = $totp->renderQrSvg(provisioningUri: $uri);
```

## Main components

- `ZanTotp`: Generates secrets (`generateSecret()`), creates and verifies codes (`generateCode()` and `verifyCode()`), builds provisioning URIs (`getProvisioningUri()`), and renders enrollment QR codes (`renderQrSvg()`).
- `_enum\TotpAlgorithm`: Enum selecting SHA-1, SHA-256, or SHA-512.

## Security, contributing, and license

- **Security:** To report a vulnerability privately, follow the instructions in [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- **License:** Licensed under the [Apache License 2.0](LICENSE).
