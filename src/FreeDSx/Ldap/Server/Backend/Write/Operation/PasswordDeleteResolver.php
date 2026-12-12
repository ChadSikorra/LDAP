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

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\AccessControl\Subject\MatchesBoundIdentity;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\PasswordDeleteCapture;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use SensitiveParameter;

use function array_diff;
use function array_filter;
use function array_push;
use function array_replace;
use function array_unique;
use function array_values;
use function count;
use function in_array;

/**
 * Names the stored userPassword values a self modify deletes by their cleartext.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PasswordDeleteResolver
{
    use MatchesBoundIdentity;

    public function __construct(private PasswordStorageService $passwordStorage) {}

    /**
     * @param list<string> $stored The userPassword values the entry holds before the modify.
     * @param ?array<string, list<string>> $storedByKey Stored values grouped by canonical attribute description.
     */
    public function resolve(
        UpdateCommand $command,
        array $stored,
        WriteContext $context,
        ?array $storedByKey = null,
    ): UpdateCommand {
        $capture = $context->passwordDeleteCapture();
        $capture?->reset();
        $byKey = $storedByKey ?? ($stored === [] ? [] : ['userpassword' => $stored]);

        $isSelf = $this->isBoundIdentity(
            $context->getToken(),
            $command->dn,
        );

        // Another identity keeps the exact match, leaving its deletes no way to test guesses against the stored values.
        if ($byKey === [] || !$isSelf) {
            return $command;
        }

        [$resolvedChanges, $remainingByKey] = $this->resolveLeadingDeletes(
            $command,
            $byKey,
            $capture,
        );

        if ($capture !== null) {
            $this->detectNonLeadingDeleteFailure(
                $command,
                $remainingByKey,
                $capture,
            );
        }

        if ($resolvedChanges === []) {
            return $command;
        }

        return new UpdateCommand(
            $command->dn,
            array_replace(
                $command->changes,
                $resolvedChanges,
            ),
            $command->systemChanges,
        );
    }

    /**
     * Resolves leading userPassword deletes per strict attribute description, tracking remaining stored values.
     *
     * @param array<string, list<string>> $storedByKey
     * @return array{array<array-key, Change>, array<string, list<string>>}
     */
    private function resolveLeadingDeletes(
        UpdateCommand $command,
        array $storedByKey,
        ?PasswordDeleteCapture $capture,
    ): array {
        $remainingByKey = $storedByKey;
        $resolved = [];

        foreach ($this->leadingDeletesByKey($command) as $strictKey => $deletes) {
            $held = $storedByKey[$strictKey] ?? [];

            if ($held === []) {
                continue;
            }

            $matches = $this->matchesFor(
                $this->valuesOf($deletes),
                $held,
                $command->dn,
            );

            if ($matches === null) {
                $this->markChangesFailed(
                    $deletes,
                    $capture,
                );

                continue;
            }

            if ($matches === []) {
                continue;
            }

            $resolved = array_replace(
                $resolved,
                $this->resolvedChanges(
                    $deletes,
                    $matches,
                ),
            );
            $remainingByKey[$strictKey] = $this->remainingAfter(
                $held,
                $matches,
            );
        }

        return [$resolved, $remainingByKey];
    }

    /**
     * The userPassword deletes ahead of any value the modify sets on the same attribute description.
     *
     * @return array<string, array<array-key, Change>>
     */
    private function leadingDeletesByKey(UpdateCommand $command): array
    {
        $password = new Attribute(AttributeTypeOid::NAME_USER_PASSWORD);
        $modified = [];
        $deletes = [];

        foreach ($command->changes as $key => $change) {
            $attribute = $change->getAttribute();

            if (!$attribute->equals($password)) {
                continue;
            }

            $strictKey = StoredPasswordGuard::strictKey($attribute);

            if ($change->getType() !== Change::TYPE_DELETE || $attribute->getValues() === []) {
                $modified[$strictKey] = true;

                continue;
            }

            if (isset($modified[$strictKey])) {
                continue;
            }

            $deletes[$strictKey][$key] = $change;
        }

        return $deletes;
    }

    /**
     * @param list<string> $held
     * @param array<string, list<string>> $matches
     * @return list<string>
     */
    private function remainingAfter(
        array $held,
        array $matches,
    ): array {
        $removed = [];

        foreach ($matches as $named) {
            array_push(
                $removed,
                ...$named,
            );
        }

        return array_values(array_diff(
            $held,
            $removed,
        ));
    }

    /**
     * Marks failure when a delete after an add tests a value not added by this modify and not held in storage.
     *
     * @param array<string, list<string>> $remainingByKey
     */
    private function detectNonLeadingDeleteFailure(
        UpdateCommand $command,
        array $remainingByKey,
        PasswordDeleteCapture $capture,
    ): void {
        $password = new Attribute(AttributeTypeOid::NAME_USER_PASSWORD);
        $wiped = [];
        $added = [];

        foreach ($command->changes as $key => $change) {
            $attribute = $change->getAttribute();

            if (!$attribute->equals($password)) {
                continue;
            }

            $strictKey = StoredPasswordGuard::strictKey($attribute);
            $values = array_values($attribute->getValues());

            if ($change->getType() === Change::TYPE_ADD) {
                if ($values === []) {
                    return;
                }

                $added[$strictKey] = [
                    ...($added[$strictKey] ?? []),
                    ...$values,
                ];

                continue;
            }

            $wipes = $change->getType() === Change::TYPE_REPLACE
                || ($change->getType() === Change::TYPE_DELETE && $values === []);

            if ($wipes) {
                $wiped[$strictKey] = true;

                continue;
            }

            $remaining = $remainingByKey[$strictKey] ?? [];

            if ($remaining === [] || isset($wiped[$strictKey]) || !isset($added[$strictKey])) {
                continue;
            }

            $hasUnknown = $this->hasUnknownDeleteValue(
                $values,
                $added[$strictKey],
                $remaining,
            );

            if ($hasUnknown) {
                $capture->markFailed($key);

                continue;
            }

            $remainingByKey[$strictKey] = array_values(array_diff(
                $remaining,
                $values,
            ));
        }
    }

    /**
     * @param array<array-key, Change> $deletes
     */
    private function markChangesFailed(
        array $deletes,
        ?PasswordDeleteCapture $capture,
    ): void {
        if ($capture === null) {
            return;
        }

        foreach ($deletes as $key => $_) {
            $capture->markFailed($key);
        }
    }

    /**
     * @param list<string> $values
     * @param list<string> $added
     * @param list<string> $stored
     */
    private function hasUnknownDeleteValue(
        array $values,
        array $added,
        array $stored,
    ): bool {
        foreach ($values as $value) {
            $known = in_array(
                $value,
                $added,
                true,
            ) || in_array(
                $value,
                $stored,
                true,
            );

            if (!$known) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<array-key, Change> $deletes
     *
     * @return list<string>
     */
    private function valuesOf(array $deletes): array
    {
        $values = [];

        foreach ($deletes as $change) {
            array_push(
                $values,
                ...$change->getAttribute()->getValues(),
            );
        }

        return array_values(array_unique($values));
    }

    /**
     * Checking stops at the first value naming nothing, since that value fails the modify as it was sent.
     *
     * @param list<string> $values
     * @param list<string> $stored
     *
     * @return ?array<string, list<string>>
     */
    private function matchesFor(
        #[SensitiveParameter]
        array $values,
        array $stored,
        Dn $owner,
    ): ?array {
        // More values than stored passwords cannot each name one, and bcrypt reads too little of a value to refuse them.
        if (count($values) > count($stored)) {
            return null;
        }

        $matches = [];

        foreach ($values as $value) {
            $named = $this->storedNamedBy(
                $value,
                $stored,
                $owner,
            );

            if ($named === []) {
                return null;
            }

            $matches[$value] = $named;
        }

        return $matches;
    }

    /**
     * @param list<string> $stored
     *
     * @return list<string>
     */
    private function storedNamedBy(
        #[SensitiveParameter]
        string $value,
        array $stored,
        Dn $owner,
    ): array {
        if (in_array($value, $stored, true)) {
            return [$value];
        }

        return array_values(array_filter(
            $stored,
            fn(string $held): bool => $this->passwordStorage->verify(
                $value,
                $held,
                $owner,
            ),
        ));
    }

    /**
     * @param array<array-key, Change> $deletes
     * @param array<string, list<string>> $matches
     *
     * @return array<array-key, Change>
     */
    private function resolvedChanges(
        array $deletes,
        array $matches,
    ): array {
        $resolved = [];

        foreach ($deletes as $key => $change) {
            $values = [];
            foreach ($change->getAttribute()->getValues() as $value) {
                array_push(
                    $values,
                    ...($matches[$value] ?? [$value]),
                );
            }
            $resolved[$key] = $this->deleteOf(
                $change,
                $values,
            );
        }

        return $resolved;
    }

    /**
     * @param list<string> $values
     */
    private function deleteOf(
        Change $change,
        array $values,
    ): Change {
        // A copy keeps the client's own change holding the values it sent.
        $attribute = clone $change->getAttribute();
        $attribute->set(...array_values(array_unique($values)));

        return Change::delete($attribute);
    }
}
