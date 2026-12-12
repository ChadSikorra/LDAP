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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Guard;

use DateTimeImmutable;
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReason;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateChange;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordBindAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindFailureRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\RecordedOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\PasswordPolicyBindStrategyInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\OldPasswordGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordExpirationRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Token\BindToken;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class OldPasswordGuardTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private const DN = 'cn=user,dc=example,dc=com';

    private const UUID = '11111111-1111-4111-8111-111111111111';

    private FrozenClock $clock;

    private RecordingLogger $logger;

    private PasswordPolicyContext $context;

    private RecordingSleeper $sleeper;

    private OperationalChanges $recordedChanges;

    private ?AccountStateChange $storedChange = null;

    private BindFailureRecorder $failureRecorder;

    private PasswordPolicyBindStrategyInterface&MockObject $strategy;

    private OldPasswordGuard $subject;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString(self::NOW);
        $this->logger = new RecordingLogger();
        $this->context = new PasswordPolicyContext();
        $this->sleeper = new RecordingSleeper();
        $this->recordedChanges = OperationalChanges::none();
        $accountStates = $this->fromContainer(
            AccountStateEvaluator::class,
            [ClockInterface::class => $this->clock],
        );
        $this->failureRecorder = $this->fromContainer(
            BindFailureRecorder::class,
            [ClockInterface::class => $this->clock],
        );
        $this->strategy = $this->createMock(PasswordPolicyBindStrategyInterface::class);
        $this->strategy->method('accountState')->willReturnCallback(
            fn(PasswordBindAttempt $attempt): AccountState => $accountStates->stateOf(
                $attempt->state,
                $attempt->policy,
            ),
        );
        $this->strategy->method('record')->willReturnCallback(
            function (
                PasswordBindAttempt $attempt,
                callable $decide,
            ): RecordedOutcome {
                $recorded = $decide($attempt->state);

                if (!$recorded instanceof RecordedOutcome) {
                    throw new LogicException('The decide callback must return a RecordedOutcome.');
                }

                $this->recordedChanges = $recorded->changes;

                return $recorded->withAccountChange($this->storedChange);
            },
        );
        $this->subject = $this->guardOver($this->strategy);
    }

    public function test_assertVerifiable_allows_an_unlocked_account(): void
    {
        $this->subject->assertVerifiable(
            $this->entry(),
            new PasswordPolicy(),
            BindToken::fromDn(self::DN),
        );

        self::assertNull($this->context->getOutcome());
        self::assertSame(
            [],
            $this->sleeper->durations,
        );
    }

    /**
     * @return array<string, array{array<string, string>, PasswordPolicy, AccountState}>
     */
    public static function refusingStateProvider(): array
    {
        $now = new DateTimeImmutable(self::NOW);

        return [
            'disabled' => [
                [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
                new PasswordPolicy(),
                AccountState::Disabled,
            ],
            'locked out' => [
                [
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => GeneralizedTime::format(
                        $now->modify('-5 minutes'),
                    ),
                ],
                new PasswordPolicy(lockout: new PasswordLockoutRules(enabled: true)),
                AccountState::LockedOut,
            ],
            'not yet valid' => [
                [PasswordPolicyOid::NAME_PWD_START_TIME => GeneralizedTime::format($now->modify('+1 hour'))],
                new PasswordPolicy(),
                AccountState::NotYetValid,
            ],
            'no longer valid' => [
                [PasswordPolicyOid::NAME_PWD_END_TIME => GeneralizedTime::format($now)],
                new PasswordPolicy(),
                AccountState::NoLongerValid,
            ],
            'idle' => [
                [PasswordPolicyOid::NAME_PWD_LAST_SUCCESS => GeneralizedTime::format($now->modify('-120 minutes'))],
                new PasswordPolicy(expiration: new PasswordExpirationRules(maxIdle: 3600)),
                AccountState::Idle,
            ],
        ];
    }

    /**
     * @param array<string, string> $attributes
     */
    #[DataProvider('refusingStateProvider')]
    public function test_assertVerifiable_refuses_every_non_bindable_state_and_logs_change_rejected(
        array $attributes,
        PasswordPolicy $policy,
        AccountState $expected,
    ): void {
        try {
            $this->subject->assertVerifiable(
                $this->entry($attributes),
                $policy,
                BindToken::fromDn(self::DN),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.'],
                [$e->getCode(), $e->getMessage()],
            );
        }

        self::assertSame(
            [$expected->value],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyChangeRejected,
                EventContext::REASON,
            ),
        );
        self::assertSame(
            [],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyBindRefused,
                EventContext::REASON,
            ),
        );
    }

    public function test_assertVerifiable_waits_initial_delay_before_refusing(): void
    {
        try {
            $this->subject->assertVerifiable(
                $this->entry([
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                ]),
                new PasswordPolicy(lockout: new PasswordLockoutRules(
                    enabled: true,
                    minDelay: 2,
                    maxDelay: 4,
                )),
                BindToken::fromDn(self::DN),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException) {
        }

        self::assertSame(
            [2.0],
            $this->sleeper->durations,
        );
    }

    public function test_assertVerifiable_withholds_account_locked_error_by_default(): void
    {
        try {
            $this->subject->assertVerifiable(
                $this->entry([
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                ]),
                new PasswordPolicy(),
                BindToken::fromDn(self::DN),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException) {
        }

        self::assertTrue($this->context->getOutcome()?->denied);
        self::assertNull($this->context->getOutcome()->errorCode);
    }

    public function test_assertVerifiable_reports_account_locked_error_when_configured(): void
    {
        try {
            $this->guardOver(
                $this->strategy,
                reportAccountLock: true,
            )->assertVerifiable(
                $this->entry([
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                ]),
                new PasswordPolicy(),
                BindToken::fromDn(self::DN),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException) {
        }

        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $this->context->getOutcome()?->errorCode,
        );
    }

    public function test_assertVerifiable_records_proxied_subject_in_change_rejected_event(): void
    {
        $proxyDn = 'cn=proxy,dc=example,dc=com';

        try {
            $this->subject->assertVerifiable(
                $this->entry([
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                ]),
                new PasswordPolicy(),
                BindToken::fromDn(
                    self::DN,
                    authorizingDn: new Dn($proxyDn),
                ),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException) {
        }

        $authorizedBy = $this->logger->valuesOf(
            ServerEvent::PasswordPolicyChangeRejected,
            EventContext::AUTHORIZED_BY,
        );
        self::assertSame(
            [EventContext::DN => $proxyDn],
            $authorizedBy[0] ?? null,
        );
    }

    /**
     * @return array<string, array{PasswordPolicy}>
     */
    public static function inactiveLockoutPolicyProvider(): array
    {
        return [
            'quality only' => [
                new PasswordPolicy(quality: new PasswordQualityRules(minLength: 8)),
            ],
            'lockout enabled with zero max failure' => [
                new PasswordPolicy(lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 0,
                )),
            ],
            'min delay without max delay' => [
                new PasswordPolicy(lockout: new PasswordLockoutRules(
                    minDelay: 2,
                    maxDelay: 0,
                )),
            ],
        ];
    }

    #[DataProvider('inactiveLockoutPolicyProvider')]
    public function test_recordFailure_skips_storage_when_policy_neither_locks_nor_delays(
        PasswordPolicy $policy,
    ): void {
        $strategy = $this->createMock(PasswordPolicyBindStrategyInterface::class);
        $strategy->expects(self::never())
            ->method('record');

        $this->guardOver($strategy)->recordFailure(
            $this->entry(),
            $policy,
            BindToken::fromDn(self::DN),
        );

        self::assertNull($this->context->getOutcome());
        self::assertSame(
            [],
            $this->sleeper->durations,
        );
    }

    public function test_recordFailure_writes_failure_without_locking_below_threshold(): void
    {
        $this->subject->recordFailure(
            $this->entry(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 3,
            )),
            BindToken::fromDn(self::DN),
        );

        self::assertNull($this->context->getOutcome());
        self::assertContains(
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
            $this->recordedAttributes(),
        );
        self::assertNotContains(
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            $this->recordedAttributes(),
        );
    }

    public function test_recordFailure_records_and_sleeps_under_delay_only_policy(): void
    {
        $this->subject->recordFailure(
            $this->entry(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: false,
                minDelay: 2,
                maxDelay: 8,
            )),
            BindToken::fromDn(self::DN),
        );

        self::assertContains(
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
            $this->recordedAttributes(),
        );
        self::assertSame(
            [2.0],
            $this->sleeper->durations,
        );
    }

    public function test_recordFailure_trips_lockout_and_reports_account_locked_when_configured(): void
    {
        $this->storedChange = new AccountStateChange(
            [],
            ['20260520120000Z'],
            AccountChangeReason::Failures,
            AccountChangeReason::Failures,
        );

        $this->guardOver(
            $this->strategy,
            reportAccountLock: true,
        )->recordFailure(
            $this->entry(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 1,
            )),
            BindToken::fromDn(self::DN),
        );

        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $this->context->getOutcome()?->errorCode,
        );
        self::assertContains(
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            $this->recordedAttributes(),
        );
        self::assertNotSame(
            [],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyAccountLocked,
                EventContext::TARGET,
            ),
        );
    }

    public function test_recordFailure_masks_account_locked_error_at_threshold_by_default(): void
    {
        $this->subject->recordFailure(
            $this->entry(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 1,
            )),
            BindToken::fromDn(self::DN),
        );

        self::assertTrue($this->context->getOutcome()?->denied);
        self::assertNull($this->context->getOutcome()->errorCode);
    }

    public function test_recordFailure_fails_closed_on_storage_busy_and_logs_state_not_recorded(): void
    {
        $strategy = $this->createMock(PasswordPolicyBindStrategyInterface::class);
        $strategy->method('record')
            ->willThrowException(new StorageBusyException('Database is locked.'));

        try {
            $this->guardOver($strategy)->recordFailure(
                $this->entry(),
                new PasswordPolicy(lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                )),
                BindToken::fromDn(self::DN),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::BUSY,
                $e->getCode(),
            );
        }

        self::assertNotSame(
            [],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyStateNotRecorded,
                EventContext::TARGET,
            ),
        );
    }

    public function test_recordFailure_fails_closed_on_storage_io_exception(): void
    {
        $strategy = $this->createMock(PasswordPolicyBindStrategyInterface::class);
        $strategy->method('record')
            ->willThrowException(new StorageIoException('Disk unavailable.'));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        $this->guardOver($strategy)->recordFailure(
            $this->entry(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 3,
            )),
            BindToken::fromDn(self::DN),
        );
    }

    private function guardOver(
        PasswordPolicyBindStrategyInterface $strategy,
        bool $reportAccountLock = false,
    ): OldPasswordGuard {
        $eventLogger = new EventLogger(
            $this->logger,
            EventLogPolicy::all(),
        );

        return new OldPasswordGuard(
            $this->failureRecorder,
            $strategy,
            $this->context,
            $eventLogger,
            new AccountChangeReporter($eventLogger),
            $this->sleeper,
            $reportAccountLock,
        );
    }

    /**
     * @param array<string, string|list<string>> $extra
     */
    private function entry(array $extra = []): Entry
    {
        return Entry::fromArray(
            self::DN,
            [
                'objectClass' => ['inetOrgPerson'],
                'cn' => ['user'],
                'entryUUID' => [self::UUID],
            ] + $extra,
        );
    }

    /**
     * @return list<string>
     */
    private function recordedAttributes(): array
    {
        $names = [];

        foreach ($this->recordedChanges->changes as $change) {
            $names[] = $change->getAttribute()->getName();
        }

        return $names;
    }
}
