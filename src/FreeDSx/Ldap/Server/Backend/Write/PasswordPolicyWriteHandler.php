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

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Write\Command\AddCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\Operation\StoredPasswordGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordModifyAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyChangeGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Enforces password policy on a plain ldapmodify of userPassword, delegating the write to a decorated handler.
 */
final readonly class PasswordPolicyWriteHandler implements WriteHandlerInterface
{
    /**
     * Change types that set a new password value.
     */
    private const SET_TYPES = [
        Change::TYPE_ADD,
        Change::TYPE_REPLACE,
    ];

    public function __construct(
        private ReadBackendInterface $backend,
        private WriteHandlerInterface $writes,
        private PasswordPolicyChangeGuard $changeGuard,
        private PasswordStorageService $passwordStorage,
    ) {}

    /**
     * Enforces policy on writes that set a password or verify an old password through a self delete.
     *
     * @throws OperationException
     */
    public function handle(
        WriteRequestInterface $request,
        WriteContext $context,
    ): void {
        if ($request instanceof AddCommand) {
            $this->handleAdd(
                $request,
                $context,
            );

            return;
        }

        if ($request instanceof UpdateCommand) {
            $this->handleUpdate(
                $request,
                $context,
            );

            return;
        }

        $this->writes->handle(
            $request,
            $context,
        );
    }

    /**
     * Setting a password while creating an entry is a password change like any other (draft-behera-10 section 4.2),
     * so it is held to the same policy. The entry has no prior state, so only quality can reject it.
     *
     * @throws OperationException
     */
    private function handleAdd(
        AddCommand $request,
        WriteContext $context,
    ): void {
        $newPasswords = $this->entryPasswordValues($request->entry);

        if ($newPasswords === []) {
            $this->writes->handle(
                $request,
                $context,
            );

            return;
        }

        $decision = $this->changeGuard->enforceAll($this->attemptsFor(
            $request->entry,
            $newPasswords,
            null,
            $this->isSelf(
                $context,
                $request->entry->getDn(),
            ),
            isNewEntry: true,
            actor: $context->getToken(),
        ));

        // Carried on the command rather than written after, so the entry is never stored without the state governing
        // it, and rather than folded into the entry, so validation still judges only what the requester supplied.
        $this->writes->handle(
            new AddCommand(
                $request->entry,
                $decision->changes->changes,
            ),
            $context,
        );

        $this->changeGuard->reportStored(
            $decision,
            $request->entry->getDn(),
        );
    }

    /**
     * @throws OperationException
     */
    private function handleUpdate(
        UpdateCommand $request,
        WriteContext $context,
    ): void {
        $newPasswords = $this->userPasswordValues(
            $request,
            self::SET_TYPES,
        );
        $isSelf = $this->isSelf(
            $context,
            $request->dn,
        );
        $hasPasswordDeletes = $isSelf && $this->hasAnyPasswordDeleteValues($request);

        if ($newPasswords === [] && !$hasPasswordDeletes) {
            $this->writes->handle(
                $request,
                $context,
            );

            return;
        }

        $entry = $this->backend->get($request->dn);

        if ($entry === null) {
            $this->writes->handle(
                $request,
                $context,
            );

            return;
        }

        $storedByKey = StoredPasswordGuard::valuesByDescription($entry);
        $hasMatchingDeletes = $hasPasswordDeletes && $this->hasMatchingPasswordDeletes(
            $request,
            $storedByKey,
        );

        if ($newPasswords === []) {
            if (!$hasMatchingDeletes) {
                $this->writes->handle(
                    $request,
                    $context,
                );

                return;
            }

            $this->handleSelfPasswordDelete(
                $request,
                $entry,
                $context,
            );

            return;
        }

        $this->handlePasswordSet(
            $request,
            $entry,
            $newPasswords,
            $storedByKey,
            $isSelf,
            $hasMatchingDeletes,
            $context,
        );
    }

    /**
     * @throws OperationException
     */
    private function handleSelfPasswordDelete(
        UpdateCommand $request,
        Entry $entry,
        WriteContext $context,
    ): void {
        $policy = $this->changeGuard->assertOldPasswordVerifiable(
            $entry,
            $context->getToken(),
        );
        $this->dispatchWithDeleteCapture(
            $request,
            $entry,
            $policy,
            $context,
        );
    }

    /**
     * @param non-empty-list<string> $newPasswords
     * @param array<string, list<string>> $storedByKey
     *
     * @throws OperationException
     */
    private function handlePasswordSet(
        UpdateCommand $request,
        Entry $entry,
        array $newPasswords,
        array $storedByKey,
        bool $isSelf,
        bool $hasPasswordDeletes,
        WriteContext $context,
    ): void {
        $leadingDeletes = $isSelf
            ? $this->leadingPasswordDeleteValues(
                $request,
                $storedByKey,
            )
            : [];
        $decision = $this->changeGuard->enforceAll($this->attemptsFor(
            $entry,
            $newPasswords,
            $leadingDeletes[0] ?? null,
            $isSelf,
            actor: $context->getToken(),
            verifiesOldPassword: $hasPasswordDeletes,
            oldPasswords: $leadingDeletes,
        ));
        $command = new UpdateCommand(
            $request->dn,
            $request->changes,
            $decision->changes->changes,
        );

        if ($hasPasswordDeletes) {
            $this->dispatchWithDeleteCapture(
                $command,
                $entry,
                $decision->policy,
                $context,
            );
        } else {
            // One command puts the new password and the state governing it in a single transaction.
            $this->writes->handle(
                $command,
                $context,
            );
        }

        $this->changeGuard->reportStored(
            $decision,
            $entry->getDn(),
        );

        // A successful self-change satisfies any pwdReset requirement, with no re-bind needed.
        $token = $context->getToken();

        if ($isSelf && $token instanceof AuthenticatedTokenInterface) {
            $token->clearMustChangePassword();
        }
    }

    /**
     * @throws OperationException
     */
    private function dispatchWithDeleteCapture(
        UpdateCommand $command,
        Entry $entry,
        ?PasswordPolicy $policy,
        WriteContext $context,
    ): void {
        if ($policy === null) {
            $this->writes->handle(
                $command,
                $context,
            );

            return;
        }

        $capture = new PasswordDeleteCapture();

        try {
            $this->writes->handle(
                $command,
                $context->withPasswordDeleteCapture($capture),
            );
        } catch (OperationException $e) {
            if ($capture->hasFailed() && $e->getCode() === ResultCode::NO_SUCH_ATTRIBUTE) {
                $this->changeGuard->recordOldPasswordFailure(
                    $entry,
                    $policy,
                    $context->getToken(),
                );
            }

            throw $e;
        }
    }

    /**
     * Every value being set must satisfy policy.
     *
     * @param non-empty-list<string> $newPasswords
     * @param list<string> $oldPasswords
     * @return non-empty-list<PasswordModifyAttempt>
     */
    private function attemptsFor(
        Entry $target,
        array $newPasswords,
        ?string $oldPassword,
        bool $isSelf,
        bool $isNewEntry = false,
        ?TokenInterface $actor = null,
        bool $verifiesOldPassword = false,
        array $oldPasswords = [],
    ): array {
        return array_map(
            fn(string $newPassword): PasswordModifyAttempt => new PasswordModifyAttempt(
                target: $target,
                newPassword: $newPassword,
                oldPassword: $oldPassword,
                isSelf: $isSelf,
                passwordIsCleartext: !$this->passwordStorage->hasScheme($newPassword),
                isNewEntry: $isNewEntry,
                actor: $actor,
                verifiesOldPassword: $verifiesOldPassword,
                oldPasswords: $oldPasswords,
            ),
            $newPasswords,
        );
    }

    /**
     * Values in leading untagged userPassword deletes before any change setting that attribute.
     *
     * @param array<string, list<string>> $storedByKey
     * @return list<string>
     */
    private function leadingPasswordDeleteValues(
        UpdateCommand $command,
        array $storedByKey,
    ): array {
        $baseKey = strtolower(AttributeTypeOid::NAME_USER_PASSWORD);

        if (!isset($storedByKey[$baseKey])) {
            return [];
        }

        $values = [];

        foreach ($command->changes as $change) {
            if (!$this->isUserPasswordChange($change)) {
                continue;
            }

            $attribute = $change->getAttribute();

            if (StoredPasswordGuard::strictKey($attribute) !== $baseKey) {
                continue;
            }

            $changeValues = $attribute->getValues();

            if ($change->getType() !== Change::TYPE_DELETE || $changeValues === []) {
                break;
            }

            foreach ($changeValues as $value) {
                $values[] = $value;
            }
        }

        return $values;
    }

    /**
     * Whether any value-bearing userPassword delete targets a non-wiped description present on the entry.
     *
     * @param array<string, list<string>> $storedByKey
     */
    private function hasMatchingPasswordDeletes(
        UpdateCommand $command,
        array $storedByKey,
    ): bool {
        $wiped = [];

        foreach ($command->changes as $change) {
            if (!$this->isUserPasswordChange($change)) {
                continue;
            }

            $attribute = $change->getAttribute();
            $strictKey = StoredPasswordGuard::strictKey($attribute);
            $values = $attribute->getValues();
            $wipes = $change->getType() === Change::TYPE_REPLACE
                || ($change->getType() === Change::TYPE_DELETE && $values === []);

            if ($wipes) {
                $wiped[$strictKey] = true;

                continue;
            }

            if ($change->getType() !== Change::TYPE_DELETE || isset($wiped[$strictKey])) {
                continue;
            }

            if (($storedByKey[$strictKey] ?? []) !== []) {
                return true;
            }
        }

        return false;
    }

    private function hasAnyPasswordDeleteValues(UpdateCommand $command): bool
    {
        return $this->userPasswordValues(
            $command,
            [Change::TYPE_DELETE],
        ) !== [];
    }

    /**
     * @return list<string>
     */
    private function entryPasswordValues(Entry $entry): array
    {
        return array_values(
            $entry->get(AttributeTypeOid::NAME_USER_PASSWORD)?->getValues() ?? [],
        );
    }

    /**
     * @param list<int> $types
     * @return list<string>
     */
    private function userPasswordValues(
        UpdateCommand $command,
        array $types,
    ): array {
        $values = [];
        foreach ($command->changes as $change) {
            if (!$this->isUserPasswordChange($change)) {
                continue;
            }
            if (!in_array($change->getType(), $types, true)) {
                continue;
            }

            foreach ($change->getAttribute()->getValues() as $value) {
                $values[] = $value;
            }
        }

        return $values;
    }

    private function isUserPasswordChange(Change $change): bool
    {
        return strcasecmp(
            $change->getAttribute()->getName(),
            AttributeTypeOid::NAME_USER_PASSWORD,
        ) === 0;
    }

    /**
     * Judged by the entry the identity resolved to, since a bind by uid or SASL username presents no DN.
     */
    private function isSelf(
        WriteContext $context,
        Dn $targetDn,
    ): bool {
        $token = $context->getToken();

        return $token instanceof AuthenticatedTokenInterface
            && $token->getResolvedDn()->normalizedString() === $targetDn->normalizedString();
    }
}
