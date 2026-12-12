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

namespace FreeDSx\Ldap\Server\Backend\Write\Operation;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;

/**
 * The userPassword an entry stores: deleted by what it verifies, validated, then encoded for storage.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StoredPassword
{
    public function __construct(
        private StoredPasswordGuard $guard,
        private PasswordStorageEncoder $encoder,
        private PasswordDeleteResolver $deletes,
    ) {}

    /**
     * The userPassword values an entry holds, read before a write to mark which values it may keep as they are.
     *
     * @return list<string>
     */
    public function valuesOf(Entry $entry): array
    {
        return $this->guard->valuesOf($entry);
    }

    /**
     * The userPassword values an entry holds, grouped by canonical attribute description.
     *
     * @return array<string, list<string>>
     */
    public function valuesByDescription(Entry $entry): array
    {
        return StoredPasswordGuard::valuesByDescription($entry);
    }

    /**
     * The modify with each userPassword value a self delete supplies in cleartext naming the stored value it verifies.
     *
     * @param list<string> $heldBefore The values the entry held before the write.
     * @param ?array<string, list<string>> $heldByDescription Stored values grouped by canonical attribute description.
     */
    public function resolveDeletes(
        UpdateCommand $command,
        array $heldBefore,
        WriteContext $context,
        ?array $heldByDescription = null,
    ): UpdateCommand {
        return $this->deletes->resolve(
            $command,
            $heldBefore,
            $context,
            $heldByDescription,
        );
    }

    /**
     * @param list<string> $heldBefore The values the entry held before the write.
     *
     * @throws OperationException
     */
    public function prepareForStorage(
        Entry $entry,
        array $heldBefore,
        WriteContext $context,
    ): void {
        $this->guard->assertStorable(
            $entry,
            $heldBefore,
            $context,
        );
        $this->encoder->encode(
            $entry,
            $heldBefore,
            $context,
        );
    }
}
