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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Guard;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\PasswordPolicyException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorageService;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordModifyAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraintChain;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordChangeDecision;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordChangeRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use SensitiveParameter;

use function array_push;
use function array_values;

/**
 * Enforces password policy on a password change, returning deltas to persist alongside it.
 */
final readonly class PasswordPolicyChangeGuard
{
    public function __construct(
        private PasswordChangeConstraintChain $changeConstraints,
        private PasswordChangeRecorder $changeRecorder,
        private PasswordPolicyResolver $resolver,
        private PasswordPolicyContext $context,
        private EventLogger $eventLogger,
        private PasswordStorageService $passwordStorage,
        private ?OldPasswordGuard $oldPasswordGuard = null,
    ) {}

    /**
     * @throws OperationException|PasswordPolicyException when the new password violates the governing policy.
     */
    public function enforce(PasswordModifyAttempt $attempt): PasswordChangeDecision
    {
        return $this->enforceAll([$attempt]);
    }

    /**
     * Validate every new value of a multi-valued password set against the same target and return the combined deltas.
     *
     * @param non-empty-list<PasswordModifyAttempt> $attempts one per new password value being set
     * @throws OperationException|PasswordPolicyException when any new value violates the governing policy.
     */
    public function enforceAll(array $attempts): PasswordChangeDecision
    {
        $primary = $attempts[0];
        $policy = $primary->policy ?? $this->resolver->resolveFor($primary->target);

        if ($policy === null) {
            return PasswordChangeDecision::none();
        }

        $state = UserPasswordState::fromEntry($primary->target);
        $replaced = $primary->isNewEntry
            ? []
            : $this->passwordValues(
                $primary->target,
                $policy->pwdAttribute,
            );
        $primaryAttempt = $this->changeAttemptFor(
            $primary,
            $state,
            $policy,
            $replaced,
        );

        $this->assertAllowed(
            $this->changeConstraints->evaluateAuthorization($primaryAttempt),
            $primary->target,
            $primary->actor,
        );
        $this->assertAllowed(
            $this->changeConstraints->evaluateSafeModify($primaryAttempt),
            $primary->target,
            $primary->actor,
        );
        $this->verifySafeModifyCredential(
            $policy,
            $primary,
        );
        $this->assertAllowed(
            $this->changeConstraints->evaluateOperation($primaryAttempt),
            $primary->target,
            $primary->actor,
        );

        foreach ($attempts as $attempt) {
            $this->assertAllowed(
                $this->changeConstraints->evaluateValue($this->changeAttemptFor(
                    $attempt,
                    $state,
                    $policy,
                    $replaced,
                )),
                $attempt->target,
                $attempt->actor,
            );
        }

        return new PasswordChangeDecision(
            $this->changeRecorder->record(
                $replaced,
                $state,
                $policy,
                $primary->isSelf,
            ),
            $state->unreadableHistoryValues > 0 && ($policy->quality->inHistory ?? 0) > 0,
        );
    }

    /**
     * Verifies a self-supplied old password under policy, returning the resolved governing policy.
     *
     * @throws OperationException
     */
    public function verifyOldPassword(
        Entry $target,
        #[SensitiveParameter]
        string $oldPassword,
        PasswordStorageService $service,
        TokenInterface $actor,
    ): ?PasswordPolicy {
        $policy = $this->resolver->resolveFor($target);

        if ($policy !== null) {
            $this->assertOldPasswordChecksAllowed(
                $target,
                $policy,
                $oldPassword,
                $actor,
            );
        }

        $storedValues = $this->strictPasswordValues(
            $target,
            AttributeTypeOid::NAME_USER_PASSWORD,
        );

        $matched = $this->matchesAny(
            $oldPassword,
            $storedValues,
            $target->getDn(),
            $service,
        );

        if ($matched) {
            return $policy;
        }

        if ($policy !== null) {
            $this->oldPasswordGuard?->recordFailure(
                $target,
                $policy,
                $actor,
            );
        }

        throw new OperationException(
            PasswordAuthenticatableInterface::INVALID_CREDENTIALS,
            ResultCode::INVALID_CREDENTIALS,
        );
    }

    /**
     * Warns of the history values a stored change dropped, naming only the entry and the attribute.
     */
    public function reportStored(
        PasswordChangeDecision $decision,
        Dn $target,
    ): void {
        if (!$decision->dropsUnreadableHistory) {
            return;
        }

        $this->eventLogger->record(
            ServerEvent::PasswordPolicyHistoryUnreadable,
            [
                EventContext::TARGET => [EventContext::DN => $target->toString()],
                EventContext::ATTRIBUTE => PasswordPolicyOid::NAME_PWD_HISTORY,
            ],
        );
    }

    /**
     * @throws OperationException
     */
    private function assertOldPasswordChecksAllowed(
        Entry $target,
        PasswordPolicy $policy,
        #[SensitiveParameter]
        string $oldPassword,
        TokenInterface $actor,
    ): void {
        $attempt = new PasswordChangeAttempt(
            newPassword: '',
            oldPassword: $oldPassword,
            state: UserPasswordState::fromEntry($target),
            policy: $policy,
            isSelf: true,
        );
        $this->assertAllowed(
            $this->changeConstraints->evaluateAuthorization($attempt),
            $target,
            $actor,
        );

        if ($oldPassword === '') {
            $this->assertAllowed(
                $this->changeConstraints->evaluateSafeModify($attempt),
                $target,
                $actor,
            );
        }

        $this->oldPasswordGuard?->assertVerifiable(
            $target,
            $policy,
            $actor,
        );
    }

    /**
     * Verifies the supplied existing password under pwdSafeModify, enforcing account state and failure tracking.
     *
     * @throws OperationException
     */
    private function verifySafeModifyCredential(
        PasswordPolicy $policy,
        PasswordModifyAttempt $attempt,
    ): void {
        if (!$attempt->isSelf || $attempt->oldPasswordVerified || $policy->change->safeModify !== true) {
            return;
        }

        $oldPassword = $attempt->oldPassword;

        if ($oldPassword === null || $oldPassword === '') {
            return;
        }

        $this->oldPasswordGuard?->assertVerifiable(
            $attempt->target,
            $policy,
            $attempt->actor,
        );

        $matched = $this->matchesAny(
            $oldPassword,
            $this->strictPasswordValues(
                $attempt->target,
                $policy->pwdAttribute,
            ),
            $attempt->target->getDn(),
            $this->passwordStorage,
        );

        if ($matched) {
            return;
        }

        $this->oldPasswordGuard?->recordFailure(
            $attempt->target,
            $policy,
            $attempt->actor,
        );
        $this->eventLogger->record(
            ServerEvent::PasswordPolicyChangeRejected,
            [EventContext::TARGET => [EventContext::DN => $attempt->target->getDn()->toString()]],
            subject: $attempt->actor,
        );

        throw new OperationException(
            PasswordAuthenticatableInterface::INVALID_CREDENTIALS,
            ResultCode::INVALID_CREDENTIALS,
        );
    }

    /**
     * @param list<string> $replaced
     */
    private function changeAttemptFor(
        PasswordModifyAttempt $attempt,
        UserPasswordState $state,
        PasswordPolicy $policy,
        array $replaced,
    ): PasswordChangeAttempt {
        return new PasswordChangeAttempt(
            newPassword: $attempt->newPassword,
            oldPassword: $attempt->oldPassword,
            state: $state,
            policy: $policy,
            isSelf: $attempt->isSelf,
            passwordIsCleartext: $attempt->passwordIsCleartext,
            currentPasswords: $replaced,
        );
    }

    /**
     * @param list<string> $storedValues
     */
    private function matchesAny(
        #[SensitiveParameter]
        string $plain,
        array $storedValues,
        Dn $owner,
        PasswordStorageService $service,
    ): bool {
        foreach ($storedValues as $stored) {
            $verified = $service->verify(
                $plain,
                $stored,
                $owner,
            );

            if ($verified) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return list<string>
     */
    private function strictPasswordValues(
        Entry $entry,
        string $attributeName,
    ): array {
        $target = new Attribute($attributeName);
        $values = [];

        foreach ($entry->getAttributes() as $attribute) {
            $same = $attribute->equals(
                $target,
                true,
            );

            if ($same) {
                array_push(
                    $values,
                    ...array_values($attribute->getValues()),
                );
            }
        }

        return $values;
    }

    /**
     * @return list<string>
     */
    private function passwordValues(
        Entry $entry,
        string $attributeName,
    ): array {
        $target = new Attribute($attributeName);
        $values = [];

        foreach ($entry->getAttributes() as $attribute) {
            if ($attribute->equals($target)) {
                array_push(
                    $values,
                    ...array_values($attribute->getValues()),
                );
            }
        }

        return $values;
    }

    /**
     * @throws OperationException
     */
    private function assertAllowed(
        PasswordPolicyOutcome $outcome,
        Entry $target,
        ?TokenInterface $actor,
    ): void {
        if (!$outcome->denied) {
            return;
        }

        $this->reject(
            $outcome,
            $target,
            $actor,
        );
    }

    /**
     * @throws OperationException
     */
    private function reject(
        PasswordPolicyOutcome $outcome,
        Entry $target,
        ?TokenInterface $actor,
    ): never {
        $this->context->setOutcome($outcome);
        $this->eventLogger->record(
            ServerEvent::PasswordPolicyChangeRejected,
            [EventContext::TARGET => [EventContext::DN => $target->getDn()->toString()]],
            subject: $actor,
        );

        throw new OperationException(
            $outcome->diagnostic,
            $outcome->ldapResultCode,
        );
    }
}
