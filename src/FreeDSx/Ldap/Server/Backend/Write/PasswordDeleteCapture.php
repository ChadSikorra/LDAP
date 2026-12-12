<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace FreeDSx\Ldap\Server\Backend\Write;

use FreeDSx\Ldap\Operation\ResultCode;

/**
 * Records whether a self value-level password delete failed to match any stored password.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class PasswordDeleteCapture
{
    private bool $failed = false;

    /**
     * @var array<array-key, true>
     */
    private array $failedChangeKeys = [];

    private ?bool $confirmed = null;

    public function reset(): void
    {
        $this->failed = false;
        $this->failedChangeKeys = [];
        $this->confirmed = null;
    }

    public function markFailed(int|string|null $changeKey = null): void
    {
        $this->failed = true;

        if ($changeKey !== null) {
            $this->failedChangeKeys[$changeKey] = true;
        }
    }

    /**
     * Confirms whether the change that aborted Modify was a flagged password delete failing with NO_SUCH_ATTRIBUTE.
     */
    public function confirmThrownAt(
        int|string $changeKey,
        int $resultCode,
    ): void {
        $this->confirmed = $resultCode === ResultCode::NO_SUCH_ATTRIBUTE
            && isset($this->failedChangeKeys[$changeKey]);
    }

    /**
     * Marks all Modify changes as applied, so any later refusal cannot be misattributed to a password delete.
     */
    public function confirmApplied(): void
    {
        $this->confirmed = false;
    }

    public function hasFailed(): bool
    {
        return $this->confirmed ?? $this->failed;
    }
}
