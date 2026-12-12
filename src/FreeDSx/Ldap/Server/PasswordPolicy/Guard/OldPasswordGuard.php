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

use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AnswerableExceptionInterface;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageResourceExhaustedException;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordBindAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindFailureRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\RecordedOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\PasswordPolicyBindStrategyInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Enforces account state and failure tracking when a password change verifies an old password.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class OldPasswordGuard
{
    public function __construct(
        private BindFailureRecorder $failureRecorder,
        private PasswordPolicyBindStrategyInterface $strategy,
        private PasswordPolicyContext $context,
        private EventLogger $eventLogger,
        private AccountChangeReporter $accountChanges,
        private SleeperInterface $sleeper,
        private bool $reportAccountLock = false,
    ) {}

    /**
     * Refuses an old-password check while the account cannot bind.
     *
     * @throws OperationException
     */
    public function assertVerifiable(
        Entry $target,
        PasswordPolicy $policy,
        ?TokenInterface $actor = null,
    ): void {
        $attempt = $this->attemptFor(
            $target,
            $policy,
            $actor,
        );
        $state = $this->strategy->accountState($attempt);

        if ($state->allowsBind()) {
            return;
        }

        $outcome = PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED);
        $this->context->setOutcome($this->lockAsReported($outcome));
        $this->eventLogger->record(
            ServerEvent::PasswordPolicyChangeRejected,
            [
                EventContext::TARGET => [EventContext::DN => $target->getDn()->toString()],
                EventContext::REASON => $state->value,
            ],
            subject: $this->subjectFor(
                $actor,
                $attempt,
            ),
        );
        $this->sleeper->sleep($this->failureRecorder->initialDelay($policy));

        throw new OperationException(
            $outcome->diagnostic,
            $outcome->ldapResultCode,
        );
    }

    /**
     * Records a failed old-password check when the policy locks out or delays failures.
     *
     * @throws OperationException
     */
    public function recordFailure(
        Entry $target,
        PasswordPolicy $policy,
        ?TokenInterface $actor = null,
    ): void {
        if (!$policy->lockout->actsOnFailures()) {
            return;
        }

        $attempt = $this->attemptFor(
            $target,
            $policy,
            $actor,
        );
        $recorded = $this->record(
            $attempt,
            $actor,
        );

        if ($recorded->outcome->denied && $recorded->stored) {
            $this->context->setOutcome($this->lockAsReported($recorded->outcome));
        }

        if ($recorded->accountChange !== null) {
            $this->accountChanges->report(
                $recorded->accountChange,
                $target->getDn(),
                $this->subjectFor(
                    $actor,
                    $attempt,
                ),
            );
        }

        $this->sleeper->sleep($recorded->delaySeconds);
    }

    /**
     * @throws OperationException
     */
    private function record(
        PasswordBindAttempt $attempt,
        ?TokenInterface $actor,
    ): RecordedOutcome {
        try {
            return $this->strategy->record(
                $attempt,
                fn(UserPasswordState $state): RecordedOutcome => $this->failureRecorder->record(
                    $state,
                    $attempt->policy,
                ),
            );
        } catch (StorageBusyException|StorageResourceExhaustedException $rolledBack) {
            $this->eventLogger->record(
                ServerEvent::PasswordPolicyStateNotRecorded,
                [
                    EventContext::TARGET => [EventContext::DN => $attempt->dn->toString()],
                    EventContext::RESULT_CODE => $rolledBack->getCode(),
                    EventContext::REASON => $rolledBack->getDiagnostic(),
                ],
                subject: $this->subjectFor(
                    $actor,
                    $attempt,
                ),
                cause: $rolledBack,
            );
            self::refuse($rolledBack);
        } catch (StorageIoException $lost) {
            self::refuse($lost);
        }
    }

    private function attemptFor(
        Entry $target,
        PasswordPolicy $policy,
        ?TokenInterface $actor,
    ): PasswordBindAttempt {
        $name = $actor?->getUsername();

        if ($name === null || $name === '') {
            $name = $target->getDn()->toString();
        }

        return new PasswordBindAttempt(
            name: $name,
            dn: $target->getDn(),
            uuid: $target->getUuidOrFail(),
            state: UserPasswordState::fromEntry($target),
            policy: $policy,
        );
    }

    /**
     * @return TokenInterface|array<string, string>
     */
    private function subjectFor(
        ?TokenInterface $actor,
        PasswordBindAttempt $attempt,
    ): TokenInterface|array {
        return $actor ?? [EventContext::USERNAME => $attempt->name];
    }

    private function lockAsReported(PasswordPolicyOutcome $outcome): PasswordPolicyOutcome
    {
        return $this->reportAccountLock
            ? $outcome
            : $outcome->withoutError();
    }

    /**
     * @throws OperationException
     */
    private static function refuse(AnswerableExceptionInterface $failure): never
    {
        throw new OperationException(
            $failure->getDiagnostic(),
            $failure->getCode(),
            $failure,
        );
    }
}
