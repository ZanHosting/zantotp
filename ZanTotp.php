<?php

declare(strict_types=1);

namespace ZanHosting\ZanTotp;

use InvalidArgumentException;
use Random\RandomException;
use SensitiveParameter;
use ZanHosting\ZanQR\_dto\QrOptions;
use ZanHosting\ZanQR\_enum\QrEccLevel;
use ZanHosting\ZanQR\_enum\QrModuleStyle;
use ZanHosting\ZanQR\ZanQR;
use ZanHosting\ZanTotp\_enum\TotpAlgorithm;
use function array_flip;
use function bindec;
use function ceil;
use function chr;
use function decbin;
use function floor;
use function hash_equals;
use function hash_hmac;
use function http_build_query;
use function is_string;
use function ord;
use function pack;
use function random_bytes;
use function rawurlencode;
use function rtrim;
use function sprintf;
use function str_pad;
use function str_split;
use function strlen;
use function strtoupper;
use function substr;
use function time;
use function unpack;
use const STR_PAD_LEFT;
use const STR_PAD_RIGHT;

/**
 * RFC 6238‑compliant Time‑based One‑Time Password (TOTP) service.
 * Supports SHA‑1, SHA‑256, SHA‑512, custom time steps, and drift tolerance.
 * Designed for authenticator‑app compatible 2FA.
 *
 * @author ZanHosting Corporation
 * @license Apache-2.0
 */
final class ZanTotp
{
    // Base32 character string
    private const string B32_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    private array $b32Lookup;

    /**
     * Configure defaults as needed.
     *
     * @param TotpAlgorithm $algorithm Default is the now widely supported
     *     SHA-256.
     * @param int $codeLength This default is plenty secure with rate limiting.
     * @param int $timeStep This is the recommended default by RFC 6238.
     */
    public function __construct(
        private TotpAlgorithm $algorithm = TotpAlgorithm::SHA256,
        private int $codeLength = 6,
        private int $timeStep = 30,
    ) {
        if ($this->timeStep < 1) {
            throw new InvalidArgumentException(
                message: 'The TOTP time step must be at least 1 second.',
            );
        }
        $this->b32Lookup = array_flip(str_split(self::B32_CHARS));
    }

    /**
     * Generate a random secret.
     *
     * @param positive-int $lengthBytes Number of bytes before encoding. Longer lengths are
     * now widely supported, so 32 bytes are being used as default.
     * @param bool $base32Output Output secret as a Base32-encoded string to
     * be entered into authenticator systems.
     *
     * @return string
     * @throws RandomException
     */
    public function generateSecret(
        int $lengthBytes = 32,
        bool $base32Output = true,
    ): string {
        $bytes = random_bytes($lengthBytes);

        if ($base32Output) {
            return self::base32Encode($bytes);
        }

        return $bytes;
    }

    /**
     * Generate a TOTP code from secret.
     *
     * @param string $secret
     * @param int|null $timestamp Unix timestamp (null = current time)
     * @param bool $base32Input Input raw bytes if set to false.
     *
     * @return string TOTP code
     */
    public function generateCode(
        #[SensitiveParameter] string $secret,
        ?int $timestamp = null,
        bool $base32Input = true,
    ): string {
        if ($secret === '') {
            throw new InvalidArgumentException(
                message: 'The TOTP secret cannot be empty.',
            );
        }

        $timestamp = $timestamp ?? time();
        $counter = (int)floor($timestamp / $this->timeStep);

        if ($base32Input) {
            $decodedSecret = self::base32Decode($secret);
            if ($decodedSecret === null) {
                throw new InvalidArgumentException(
                    message: 'The TOTP secret is not valid Base32.',
                );
            }
            if ($decodedSecret === '') {
                throw new InvalidArgumentException(
                    message: 'The TOTP secret cannot be empty.',
                );
            }
            $secret = $decodedSecret;
        }

        $counterBytes = pack('J', $counter);

        $hash = hash_hmac(
            $this->algorithm->value,
            $counterBytes,
            $secret,
            true,
        );

        //==== Dynamic truncation (RFC 4226) ====//

        // Take the last byte of the HMAC and use its lower 4 bits as an offset (0–15)
        // This is the "dynamic" part of dynamic truncation: it chooses where in the HMAC
        // to start extracting 4 bytes, making the truncation position depend on the hash itself.
        $offset = ord($hash[-1]) & 0x0F;

        // Extract 4 bytes from the HMAC starting at the computed offset
        // These 4 bytes will be turned into a 31-bit integer that forms the basis of the OTP.
        $chunk = substr($hash, $offset, 4);

        // Interpret the 4-byte chunk as a big-endian unsigned 32-bit integer
        // RFC 4226 specifies big-endian order ("network order") for this step.
        $value = unpack('N', $chunk)[1];

        // Clear the most significant bit to ensure the value is a positive 31-bit integer
        // This avoids negative numbers and keeps the value in the range [0, 2^31 - 1].
        $truncated = $value & 0x7FFFFFFF;

        // Reduce the 31-bit integer to the desired number of digits using modulo 10^CODE_LENGTH
        // This is what turns the large integer into a short numeric OTP code.
        $code = $truncated % (10 ** $this->codeLength);

        // Left-pad the code with zeros so it always has exactly CODE_LENGTH digits
        // e.g., "123" becomes "000123" for a 6-digit code.
        return $this->normalizeCode($code);
    }

    /**
     * Verify a TOTP code against secret.
     *
     * @param int|string $code 6-digit code to verify
     * @param string $secret
     * @param int $toleranceSteps Number of time steps to check before/after
     * @param bool $base32Input Input raw bytes if set to false.
     *
     * @return bool True if code is valid
     */
    public function verifyCode(
        int|string $code,
        #[SensitiveParameter] string $secret,
        int $toleranceSteps = 1,
        bool $base32Input = true,
    ): bool {
        if ($toleranceSteps < 0 || $toleranceSteps > 10) {
            throw new InvalidArgumentException(
                message: 'The TOTP tolerance must be between 0 and 10 time steps.',
            );
        }
        $code = $this->normalizeCode($code);
        $now = time();

        // Check current time window in constant time
        $current = $this->generateCode(
            $secret,
            $now,
            $base32Input,
        );
        $matched = hash_equals(known_string: $current, user_string: $code);

        // Check past and future time windows without short-circuiting
        for ($i = 1; $i <= $toleranceSteps; $i++) {
            $past = $this->generateCode(
                $secret,
                $now - ($i * $this->timeStep),
                $base32Input,
            );
            $matched = hash_equals(known_string: $past, user_string: $code) || $matched;

            $future = $this->generateCode(
                $secret,
                $now + ($i * $this->timeStep),
                $base32Input,
            );
            $matched = hash_equals(known_string: $future, user_string: $code) || $matched;
        }

        return $matched;
    }

    /**
     * Generate otpauth:// URI for QR code generation.
     *
     * @param string $secret
     * @param string $accountName User identifier (email or username)
     * @param string $issuer Application/site name
     * @param bool $base32Input
     *
     * @return string otpauth:// URI
     */
    public function getProvisioningUri(
        #[SensitiveParameter] string $secret,
        string $accountName,
        string $issuer,
        bool $base32Input = true,
    ): string {
        if (!$base32Input) {
            $secret = $this->base32Encode($secret);
        }

        $params = http_build_query(
            data: [
                'secret' => $secret,
                'issuer' => $issuer,
                'algorithm' => $this->algorithm->value,
                'digits' => $this->codeLength,
                'period' => $this->timeStep,
            ],
            arg_separator: '&',
        );

        $label = rawurlencode($issuer) . ':' . rawurlencode($accountName);

        return "otpauth://totp/{$label}?{$params}";
    }

    /**
     * Render a provisioning URI as inline SVG markup for authenticator
     * enrollment.
     *
     * @param string $provisioningUri otpauth:// URI
     *
     * @return string SVG markup using currentColor circular modules
     */
    public function renderQrSvg(string $provisioningUri): string
    {
        return new ZanQR()->renderSvg(
            $provisioningUri,
            new QrOptions(
                eccLevel: QrEccLevel::L,
                moduleStyle: QrModuleStyle::CIRCULAR,
                circleRadius: 0.4,
                darkColor: 'currentColor',
                lightColor: 'transparent',
            ),
        );
    }

    private function normalizeCode(int|string $code): string
    {
        if (is_string($code)) {
            return $code;
        }
        return sprintf('%0' . $this->codeLength . 'd', $code);
    }

    /**
     * Encode bytes to base32 (RFC 4648).
     *
     * @param string $data Raw bytes
     *
     * @return string Base32-encoded string (uppercase, no padding)
     */
    private function base32Encode(string $data): string
    {
        $encoded = '';
        $bits = '';

        $len = strlen($data);
        for ($i = 0; $i < $len; $i++) {
            $bits .= str_pad(
                decbin(ord($data[$i])),
                8,
                '0',
                STR_PAD_LEFT,
            );
        }

        $bits = str_pad(
            $bits,
            (int)(ceil(strlen($bits) / 5) * 5),
            '0',
            STR_PAD_RIGHT,
        );

        $len = strlen($bits);
        for ($i = 0; $i < $len; $i += 5) {
            $chunk = bindec(substr($bits, $i, 5));
            $encoded .= self::B32_CHARS[$chunk];
        }

        return $encoded;
    }

    /**
     * Decode base32 to bytes (RFC 4648).
     *
     * @param string $data Base32-encoded string
     *
     * @return string|null Raw bytes
     */
    private function base32Decode(string $data): ?string
    {
        $data = strtoupper($data);
        $data = rtrim($data, '=');
        $decoded = '';
        // Accumulate 5 bits per character; emit a byte whenever 8 bits are ready and discard trailing padding bits.
        $buffer = 0;
        $bufferedBits = 0;

        $len = strlen($data);
        for ($i = 0; $i < $len; $i++) {
            $char = $this->b32Lookup[$data[$i]] ?? null;

            if ($char === null) {
                return null;
            }

            $buffer = ($buffer << 5) | $char;
            $bufferedBits += 5;
            if ($bufferedBits >= 8) {
                $bufferedBits -= 8;
                $decoded .= chr(($buffer >> $bufferedBits) & 0xFF);
                $buffer &= (1 << $bufferedBits) - 1;
            }
        }

        return $decoded;
    }
}
