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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Constraint;

use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\AllowUserChangeConstraint;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\MinAgeConstraint;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraint;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraintChain;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\SafeModifyConstraint;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordChangeRules;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\PasswordPolicy\RecordingPasswordChangeConstraint;

final class PasswordChangeConstraintChainTest extends TestCase
{
    public function test_empty_chain_returns_allow(): void
    {
        $chain = new PasswordChangeConstraintChain([]);

        self::assertEquals(
            PasswordPolicyOutcome::allow(),
            $chain->evaluate($this->attempt()),
        );
    }

    public function test_all_passing_constraints_return_allow(): void
    {
        $passing = $this->stubConstraint(null);

        $chain = new PasswordChangeConstraintChain([
            $passing,
            $passing,
            $passing,
        ]);

        self::assertEquals(
            PasswordPolicyOutcome::allow(),
            $chain->evaluate($this->attempt()),
        );
    }

    public function test_first_denying_constraint_short_circuits(): void
    {
        $firstDeny = $this->stubConstraint(
            PasswordPolicyOutcome::deny(
                PwdPolicyError::PASSWORD_TOO_SHORT,
                ResultCode::CONSTRAINT_VIOLATION,
                'first',
            ),
        );
        $secondDeny = $this->stubConstraint(
            PasswordPolicyOutcome::deny(
                PwdPolicyError::PASSWORD_IN_HISTORY,
                ResultCode::CONSTRAINT_VIOLATION,
                'second',
            ),
        );

        $chain = new PasswordChangeConstraintChain([
            $firstDeny,
            $secondDeny,
        ]);

        $outcome = $chain->evaluate($this->attempt());

        self::assertSame(
            PwdPolicyError::PASSWORD_TOO_SHORT,
            $outcome->errorCode,
        );
    }

    public function test_passing_chain_visits_every_constraint(): void
    {
        $first = new RecordingPasswordChangeConstraint();
        $second = new RecordingPasswordChangeConstraint();
        $third = new RecordingPasswordChangeConstraint();

        $chain = new PasswordChangeConstraintChain([
            $first,
            $second,
            $third,
        ]);
        $chain->evaluate($this->attempt());

        self::assertCount(
            1,
            $first->invocations,
        );
        self::assertCount(
            1,
            $second->invocations,
        );
        self::assertCount(
            1,
            $third->invocations,
        );
    }

    public function test_passes_attempt_through(): void
    {
        $state = new UserPasswordState();
        $policy = new PasswordPolicy();
        $constraint = new RecordingPasswordChangeConstraint();

        $given = $this->attempt(
            state: $state,
            policy: $policy,
            oldPassword: 'oldpw',
            isSelf: false,
        );

        $chain = new PasswordChangeConstraintChain([$constraint]);
        $chain->evaluate($given);

        self::assertSame(
            [$given],
            $constraint->invocations,
        );
    }

    public function test_staged_chain_evaluates_each_stage_independently(): void
    {
        $auth = $this->stubConstraint(PasswordPolicyOutcome::deny(
            PwdPolicyError::PASSWORD_MOD_NOT_ALLOWED,
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            'auth',
        ));
        $safe = $this->stubConstraint(PasswordPolicyOutcome::deny(
            PwdPolicyError::MUST_SUPPLY_OLD_PASSWORD,
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            'safe',
        ));
        $op = $this->stubConstraint(PasswordPolicyOutcome::deny(
            PwdPolicyError::PASSWORD_TOO_YOUNG,
            ResultCode::CONSTRAINT_VIOLATION,
            'op',
        ));
        $value = $this->stubConstraint(PasswordPolicyOutcome::deny(
            PwdPolicyError::PASSWORD_TOO_SHORT,
            ResultCode::CONSTRAINT_VIOLATION,
            'value',
        ));
        $chain = PasswordChangeConstraintChain::staged(
            authorization: [$auth],
            safeModify: [$safe],
            operation: [$op],
            value: [$value],
        );
        $attempt = $this->attempt();

        self::assertSame(
            [
                PwdPolicyError::PASSWORD_MOD_NOT_ALLOWED,
                PwdPolicyError::MUST_SUPPLY_OLD_PASSWORD,
                PwdPolicyError::PASSWORD_TOO_YOUNG,
                PwdPolicyError::PASSWORD_TOO_SHORT,
            ],
            [
                $chain->evaluateAuthorization($attempt)->errorCode,
                $chain->evaluateSafeModify($attempt)->errorCode,
                $chain->evaluateOperation($attempt)->errorCode,
                $chain->evaluateValue($attempt)->errorCode,
            ],
        );
    }

    public function test_flat_constructor_routes_built_in_constraints_to_their_stages(): void
    {
        $clock = FrozenClock::fromString('2026-05-20T12:00:00Z');
        $chain = new PasswordChangeConstraintChain([
            new AllowUserChangeConstraint(),
            new SafeModifyConstraint(),
            new MinAgeConstraint($clock),
        ]);
        $attempt = $this->attempt(
            state: new UserPasswordState(changedAt: $clock->now()->modify('-10 minutes')),
            policy: new PasswordPolicy(change: new PasswordChangeRules(
                minAge: 3600,
                allowUserChange: false,
                safeModify: true,
            )),
            oldPassword: null,
        );

        self::assertSame(
            [
                PwdPolicyError::PASSWORD_MOD_NOT_ALLOWED,
                PwdPolicyError::MUST_SUPPLY_OLD_PASSWORD,
                PwdPolicyError::PASSWORD_TOO_YOUNG,
                null,
            ],
            [
                $chain->evaluateAuthorization($attempt)->errorCode,
                $chain->evaluateSafeModify($attempt)->errorCode,
                $chain->evaluateOperation($attempt)->errorCode,
                $chain->evaluateValue($attempt)->errorCode,
            ],
        );
    }

    public function test_staged_value_only_keeps_built_in_constraints_in_value_stage(): void
    {
        $clock = FrozenClock::fromString('2026-05-20T12:00:00Z');
        $chain = PasswordChangeConstraintChain::staged(
            value: [new MinAgeConstraint($clock)],
        );
        $attempt = $this->attempt(
            state: new UserPasswordState(changedAt: $clock->now()->modify('-10 minutes')),
            policy: new PasswordPolicy(change: new PasswordChangeRules(minAge: 3600)),
        );

        self::assertSame(
            [
                null,
                PwdPolicyError::PASSWORD_TOO_YOUNG,
            ],
            [
                $chain->evaluateOperation($attempt)->errorCode,
                $chain->evaluateValue($attempt)->errorCode,
            ],
        );
    }

    public function test_flat_constructor_preserves_caller_order_in_evaluate(): void
    {
        $first = $this->stubConstraint(PasswordPolicyOutcome::deny(
            PwdPolicyError::PASSWORD_TOO_SHORT,
            ResultCode::CONSTRAINT_VIOLATION,
            'first',
        ));
        $chain = new PasswordChangeConstraintChain([
            $first,
            new AllowUserChangeConstraint(),
        ]);
        $attempt = $this->attempt(
            policy: new PasswordPolicy(change: new PasswordChangeRules(allowUserChange: false)),
        );

        self::assertSame(
            PwdPolicyError::PASSWORD_TOO_SHORT,
            $chain->evaluate($attempt)->errorCode,
        );
    }

    private function attempt(
        ?UserPasswordState $state = null,
        ?PasswordPolicy $policy = null,
        ?string $oldPassword = null,
        bool $isSelf = true,
    ): PasswordChangeAttempt {
        return new PasswordChangeAttempt(
            newPassword: 'newpw',
            oldPassword: $oldPassword,
            state: $state ?? new UserPasswordState(),
            policy: $policy ?? new PasswordPolicy(),
            isSelf: $isSelf,
        );
    }

    private function stubConstraint(?PasswordPolicyOutcome $outcome): PasswordChangeConstraint
    {
        $stub = $this->createMock(PasswordChangeConstraint::class);
        $stub
            ->method('check')
            ->willReturn($outcome);

        return $stub;
    }
}
