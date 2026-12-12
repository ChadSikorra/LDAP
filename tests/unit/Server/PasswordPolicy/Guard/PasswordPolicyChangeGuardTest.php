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

use DateInterval;
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordBindAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordModifyAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindFailureRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraintChain;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\RecordedOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\PasswordPolicyBindStrategyInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\OldPasswordGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyChangeGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\HistoryEntry;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordChangeRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordChangeRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Token\BindToken;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use FreeDSx\Ldap\ServerOptions;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;

final class PasswordPolicyChangeGuardTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private const DN = 'cn=user,dc=foo,dc=bar';

    private const UNREADABLE_HISTORY = [
        'not-a-history-value',
        '20240101000000.919Z#1.3.6.1.4.1.1466.115.121.1.40#{SSHA}three-fields',
    ];

    private FrozenClock $clock;

    private PasswordPolicyContext $context;

    private RecordingLogger $logger;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString(self::NOW);
        $this->context = new PasswordPolicyContext();
        $this->logger = new RecordingLogger();
    }

    public function test_no_governing_policy_yields_no_changes(): void
    {
        $changes = $this->guard(null)->enforce(
            $this->attempt($this->entry(), 'whatever'),
        )->changes;

        self::assertTrue($changes->isEmpty());
        self::assertNull($this->context->getOutcome());
    }

    public function test_too_short_password_is_rejected(): void
    {
        $this->assertRejectedWith(
            PwdPolicyError::PASSWORD_TOO_SHORT,
            ResultCode::CONSTRAINT_VIOLATION,
            fn(): mixed => $this->guard(new PasswordPolicy(
                quality: new PasswordQualityRules(minLength: 8),
            ))->enforce($this->attempt($this->entry(), 'short')),
        );
    }

    public function test_change_within_min_age_is_rejected(): void
    {
        $this->assertRejectedWith(
            PwdPolicyError::PASSWORD_TOO_YOUNG,
            ResultCode::CONSTRAINT_VIOLATION,
            fn(): mixed => $this->guard(new PasswordPolicy(
                change: new PasswordChangeRules(minAge: 3600),
            ))->enforce($this->attempt(
                $this->entry([
                    PasswordPolicyOid::NAME_PWD_CHANGED_TIME => $this->minutesAgo(30),
                ]),
                'a-fresh-password',
            )),
        );
    }

    public function test_reused_password_is_rejected(): void
    {
        $this->assertRejectedWith(
            PwdPolicyError::PASSWORD_IN_HISTORY,
            ResultCode::CONSTRAINT_VIOLATION,
            fn(): mixed => $this->guard(new PasswordPolicy(
                quality: new PasswordQualityRules(inHistory: 5),
            ))->enforce($this->attempt(
                $this->entry([
                    PasswordPolicyOid::NAME_PWD_HISTORY => $this->historyValue('reused-password'),
                ]),
                'reused-password',
            )),
        );
    }

    public function test_safe_modify_requires_the_old_password(): void
    {
        $this->assertRejectedWith(
            PwdPolicyError::MUST_SUPPLY_OLD_PASSWORD,
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            fn(): mixed => $this->guard(new PasswordPolicy(
                change: new PasswordChangeRules(safeModify: true),
            ))->enforce($this->attempt($this->entry(), 'a-fresh-password')),
        );
    }

    public function test_self_change_blocked_when_not_allowed(): void
    {
        $this->assertRejectedWith(
            PwdPolicyError::PASSWORD_MOD_NOT_ALLOWED,
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            fn(): mixed => $this->guard(new PasswordPolicy(
                change: new PasswordChangeRules(allowUserChange: false),
            ))->enforce($this->attempt($this->entry(), 'a-fresh-password')),
        );
    }

    public function test_allowed_change_returns_bookkeeping_deltas(): void
    {
        $changes = $this->guard(new PasswordPolicy(
            quality: new PasswordQualityRules(inHistory: 3),
        ))->enforce($this->attempt(
            $this->entry([PasswordPolicyOid::NAME_PWD_RESET => 'TRUE']),
            'a-fresh-password',
            '{BCRYPT}' . password_hash('a-fresh-password', PASSWORD_BCRYPT, ['cost' => 4]),
        ))->changes;

        self::assertNull($this->context->getOutcome());
        $names = $this->changedAttributes($changes->changes);
        self::assertContains(
            PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
            $names,
        );
        self::assertContains(
            PasswordPolicyOid::NAME_PWD_HISTORY,
            $names,
        );
        self::assertContains(
            PasswordPolicyOid::NAME_PWD_RESET,
            $names,
        );
    }

    public function test_admin_reset_is_exempt_from_safe_modify_and_min_age(): void
    {
        $changes = $this->guard(new PasswordPolicy(
            change: new PasswordChangeRules(
                minAge: 3600,
                safeModify: true,
            ),
        ))->enforce($this->attempt(
            $this->entry([
                PasswordPolicyOid::NAME_PWD_CHANGED_TIME => $this->minutesAgo(30),
            ]),
            'admin-set-password',
            isSelf: false,
        ))->changes;

        self::assertNull($this->context->getOutcome());
        self::assertContains(
            PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
            $this->changedAttributes($changes->changes),
        );
    }

    public function test_a_stored_change_warns_of_history_values_it_cannot_read_naming_only_the_entry_and_attribute(): void
    {
        $guard = $this->guard(new PasswordPolicy(
            quality: new PasswordQualityRules(inHistory: 3),
        ));
        $decision = $guard->enforce($this->attempt(
            $this->entry([PasswordPolicyOid::NAME_PWD_HISTORY => self::UNREADABLE_HISTORY]),
            'a-fresh-password',
        ));

        $guard->reportStored(
            $decision,
            new Dn(self::DN),
        );

        $context = $this->contextOf(ServerEvent::PasswordPolicyHistoryUnreadable);
        self::assertSame(
            [EventContext::DN => self::DN],
            $context[EventContext::TARGET] ?? null,
        );
        self::assertSame(
            PasswordPolicyOid::NAME_PWD_HISTORY,
            $context[EventContext::ATTRIBUTE] ?? null,
        );
        self::assertStringNotContainsString(
            'not-a-history-value',
            json_encode(
                $this->logger->records,
                JSON_THROW_ON_ERROR,
            ),
        );
    }

    public function test_a_change_drops_the_history_values_it_cannot_read(): void
    {
        $readable = $this->historyValue('an-old-password');

        $changes = $this->guard(new PasswordPolicy(
            quality: new PasswordQualityRules(inHistory: 3),
        ))->enforce($this->attempt(
            $this->entry([PasswordPolicyOid::NAME_PWD_HISTORY => [$readable, ...self::UNREADABLE_HISTORY]]),
            'a-fresh-password',
        ))->changes;

        self::assertSame(
            [$readable],
            $this->historyWrittenBy($changes->changes),
        );
    }

    public function test_a_change_under_a_policy_keeping_no_history_does_not_warn_of_its_values(): void
    {
        $guard = $this->guard(new PasswordPolicy());
        $decision = $guard->enforce($this->attempt(
            $this->entry([PasswordPolicyOid::NAME_PWD_HISTORY => self::UNREADABLE_HISTORY]),
            'a-fresh-password',
        ));

        $guard->reportStored(
            $decision,
            new Dn(self::DN),
        );

        self::assertNotContains(
            ServerEvent::PasswordPolicyHistoryUnreadable->value,
            $this->recordedEvents(),
        );
    }

    /**
     * @return array<string, array{PasswordPolicy, string, array<string, string>}>
     */
    public static function safeModifyConstraintOrderingProvider(): array
    {
        return [
            'min age' => [
                new PasswordPolicy(change: new PasswordChangeRules(
                    minAge: 3600,
                    safeModify: true,
                )),
                'a-fresh-password',
                [PasswordPolicyOid::NAME_PWD_CHANGED_TIME => '20260520113000Z'],
            ],
            'quality' => [
                new PasswordPolicy(
                    quality: new PasswordQualityRules(minLength: 12),
                    change: new PasswordChangeRules(safeModify: true),
                ),
                'short',
                [],
            ],
            'history' => [
                new PasswordPolicy(
                    quality: new PasswordQualityRules(inHistory: 5),
                    change: new PasswordChangeRules(safeModify: true),
                ),
                'current-password',
                [],
            ],
        ];
    }

    /**
     * @param array<string, string> $extra
     */
    #[DataProvider('safeModifyConstraintOrderingProvider')]
    public function test_wrong_old_password_under_safe_modify_is_rejected_before_change_constraints(
        PasswordPolicy $policy,
        string $newPassword,
        array $extra,
    ): void {
        try {
            $this->guard($policy)->enforce($this->attempt(
                $this->entry(['userPassword' => 'current-password'] + $extra),
                $newPassword,
                'wrong-old',
            ));
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }
    }

    public function test_allow_user_change_false_refuses_wrong_old_password_under_safe_modify_without_recording(): void
    {
        $strategy = $this->createMock(PasswordPolicyBindStrategyInterface::class);
        $strategy->expects(self::never())
            ->method('record');

        $this->assertRejectedWith(
            PwdPolicyError::PASSWORD_MOD_NOT_ALLOWED,
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            fn(): mixed => $this->guard(
                new PasswordPolicy(
                    change: new PasswordChangeRules(
                        allowUserChange: false,
                        safeModify: true,
                    ),
                    lockout: new PasswordLockoutRules(
                        enabled: true,
                        maxFailure: 3,
                    ),
                ),
                $this->oldPasswordGuardOver($strategy),
            )->enforce($this->attempt(
                $this->entry(['userPassword' => 'current-password']),
                'a-fresh-password',
                'wrong-old',
            )),
        );
    }

    public function test_verifyOldPassword_checks_allow_user_change_before_verifying_old_password(): void
    {
        $strategy = $this->createMock(PasswordPolicyBindStrategyInterface::class);
        $strategy->expects(self::never())
            ->method('record');
        $service = $this->fromContainer(PasswordStorageService::class);

        $this->assertRejectedWith(
            PwdPolicyError::PASSWORD_MOD_NOT_ALLOWED,
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            fn(): mixed => $this->guard(
                new PasswordPolicy(
                    change: new PasswordChangeRules(allowUserChange: false),
                    lockout: new PasswordLockoutRules(
                        enabled: true,
                        maxFailure: 3,
                    ),
                ),
                $this->oldPasswordGuardOver($strategy),
            )->verifyOldPassword(
                $this->entry(['userPassword' => 'current-password']),
                'wrong-old',
                $service,
                BindToken::fromDn(self::DN),
            ),
        );
    }

    public function test_verifyOldPassword_with_empty_old_password_under_safe_modify_requires_old_password(): void
    {
        $strategy = $this->createMock(PasswordPolicyBindStrategyInterface::class);
        $strategy->expects(self::never())
            ->method('record');
        $service = $this->fromContainer(PasswordStorageService::class);

        $this->assertRejectedWith(
            PwdPolicyError::MUST_SUPPLY_OLD_PASSWORD,
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            fn(): mixed => $this->guard(
                new PasswordPolicy(
                    change: new PasswordChangeRules(safeModify: true),
                    lockout: new PasswordLockoutRules(
                        enabled: true,
                        maxFailure: 3,
                    ),
                ),
                $this->oldPasswordGuardOver($strategy),
            )->verifyOldPassword(
                $this->entry(['userPassword' => 'current-password']),
                '',
                $service,
                BindToken::fromDn(self::DN),
            ),
        );
    }

    public function test_assertOldPasswordVerifiable_checks_allow_user_change_before_account_state(): void
    {
        $strategy = $this->createMock(PasswordPolicyBindStrategyInterface::class);
        $strategy->expects(self::never())
            ->method('accountState');

        $this->assertRejectedWith(
            PwdPolicyError::PASSWORD_MOD_NOT_ALLOWED,
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            fn(): mixed => $this->guard(
                new PasswordPolicy(change: new PasswordChangeRules(allowUserChange: false)),
                $this->oldPasswordGuardOver($strategy),
            )->assertOldPasswordVerifiable(
                $this->entry([
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                ]),
                BindToken::fromDn(self::DN),
            ),
        );
    }

    public function test_wrong_old_password_tripping_lockout_preserves_account_locked_outcome(): void
    {
        $guard = $this->guard(
            new PasswordPolicy(
                change: new PasswordChangeRules(safeModify: true),
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 1,
                ),
            ),
            $this->oldPasswordGuardOver(
                $this->recordingStrategy(),
                reportAccountLock: true,
            ),
        );

        try {
            $guard->enforce($this->attempt(
                $this->entry(['userPassword' => 'current-password']),
                'a-fresh-password',
                'wrong-old',
            ));
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }

        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $this->context->getOutcome()?->errorCode,
        );
    }

    public function test_verifyOldPassword_ignores_option_tagged_password_values(): void
    {
        $service = $this->fromContainer(PasswordStorageService::class);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->guard(new PasswordPolicy())->verifyOldPassword(
            $this->entry([
                'userPassword' => 'current-password',
                'userPassword;x-legacy' => 'legacy-password',
            ]),
            'legacy-password',
            $service,
            BindToken::fromDn(self::DN),
        );
    }

    protected function makeServerOptions(): ServerOptions
    {
        return TestServerOptions::cheaplyHashed();
    }

    private function assertRejectedWith(
        int $expectedError,
        int $expectedResultCode,
        callable $act,
    ): void {
        try {
            $act();
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                $expectedResultCode,
                $e->getCode(),
            );
        }

        self::assertSame(
            $expectedError,
            $this->context->getOutcome()?->errorCode,
        );
        self::assertContains(
            ServerEvent::PasswordPolicyChangeRejected->value,
            $this->recordedEvents(),
        );
    }

    private function attempt(
        Entry $target,
        string $newPassword,
        ?string $oldPassword = null,
        bool $isSelf = true,
    ): PasswordModifyAttempt {
        return new PasswordModifyAttempt(
            target: $target,
            newPassword: $newPassword,
            oldPassword: $oldPassword,
            isSelf: $isSelf,
        );
    }

    private function guard(
        ?PasswordPolicy $policy,
        ?OldPasswordGuard $oldPasswordGuard = null,
    ): PasswordPolicyChangeGuard {
        return new PasswordPolicyChangeGuard(
            $this->fromContainer(
                PasswordChangeConstraintChain::class,
                [ClockInterface::class => $this->clock],
            ),
            $this->fromContainer(
                PasswordChangeRecorder::class,
                [ClockInterface::class => $this->clock],
            ),
            new PasswordPolicyResolver(
                $this->createMock(ReadBackendInterface::class),
                null,
                $policy,
            ),
            $this->context,
            new EventLogger(
                $this->logger,
                EventLogPolicy::all(),
            ),
            $this->fromContainer(PasswordStorageService::class),
            $oldPasswordGuard,
        );
    }

    private function oldPasswordGuardOver(
        PasswordPolicyBindStrategyInterface $strategy,
        bool $reportAccountLock = false,
    ): OldPasswordGuard {
        $eventLogger = new EventLogger(
            $this->logger,
            EventLogPolicy::all(),
        );

        return new OldPasswordGuard(
            $this->fromContainer(
                BindFailureRecorder::class,
                [ClockInterface::class => $this->clock],
            ),
            $strategy,
            $this->context,
            $eventLogger,
            new AccountChangeReporter($eventLogger),
            new RecordingSleeper(),
            $reportAccountLock,
        );
    }

    private function recordingStrategy(): PasswordPolicyBindStrategyInterface
    {
        $accountStates = $this->fromContainer(
            AccountStateEvaluator::class,
            [ClockInterface::class => $this->clock],
        );
        $strategy = $this->createMock(PasswordPolicyBindStrategyInterface::class);
        $strategy->method('accountState')->willReturnCallback(
            fn(PasswordBindAttempt $attempt): AccountState => $accountStates->stateOf(
                $attempt->state,
                $attempt->policy,
            ),
        );
        $strategy->method('record')->willReturnCallback(
            function (
                PasswordBindAttempt $attempt,
                callable $decide,
            ): RecordedOutcome {
                $recorded = $decide($attempt->state);

                if (!$recorded instanceof RecordedOutcome) {
                    throw new LogicException('The decide callback must return a RecordedOutcome.');
                }

                return $recorded;
            },
        );

        return $strategy;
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
                'entryUUID' => ['11111111-1111-4111-8111-111111111111'],
            ] + $extra,
        );
    }

    private function minutesAgo(int $minutes): string
    {
        return GeneralizedTime::format(
            $this->clock
                ->now()
                ->sub(new DateInterval(sprintf('PT%dM', $minutes))),
        );
    }

    private function historyValue(string $plaintext): string
    {
        return HistoryEntry::forStoredPassword(
            $this->clock->now(),
            '{BCRYPT}' . password_hash($plaintext, PASSWORD_BCRYPT, ['cost' => 4]),
        )->encode();
    }

    /**
     * @param list<Change> $changes
     * @return list<string>
     */
    private function changedAttributes(array $changes): array
    {
        return array_map(
            static fn(Change $change): string => $change->getAttribute()->getName(),
            $changes,
        );
    }

    /**
     * @param list<Change> $changes
     * @return list<string>
     */
    private function historyWrittenBy(array $changes): array
    {
        foreach ($changes as $change) {
            if ($change->getAttribute()->getName() === PasswordPolicyOid::NAME_PWD_HISTORY) {
                return array_values($change->getAttribute()->getValues());
            }
        }

        self::fail('The change wrote no history.');
    }

    /**
     * @return array<string, mixed>
     */
    private function contextOf(ServerEvent $event): array
    {
        foreach ($this->logger->records as $record) {
            if (($record['context'][EventContext::EVENT] ?? null) === $event->value) {
                return $record['context'];
            }
        }

        self::fail(sprintf(
            'The %s event was not recorded.',
            $event->value,
        ));
    }

    /**
     * @return list<string>
     */
    private function recordedEvents(): array
    {
        $events = [];
        foreach ($this->logger->records as $record) {
            $event = $record['context']['event'] ?? null;
            if (is_string($event)) {
                $events[] = $event;
            }
        }

        return $events;
    }
}
