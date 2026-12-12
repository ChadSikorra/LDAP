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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Constraint;

use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;

/**
 * Ordered pipeline of {@see PasswordChangeConstraint}s; the first violation short-circuits evaluation.
 */
final readonly class PasswordChangeConstraintChain
{
    /**
     * @var list<PasswordChangeConstraint>
     */
    private array $allConstraints;

    /**
     * @var list<PasswordChangeConstraint>
     */
    private array $authorizationConstraints;

    /**
     * @var list<PasswordChangeConstraint>
     */
    private array $safeModifyConstraints;

    /**
     * @var list<PasswordChangeConstraint>
     */
    private array $operationConstraints;

    /**
     * @var list<PasswordChangeConstraint>
     */
    private array $valueConstraints;

    /**
     * @param list<PasswordChangeConstraint> $constraints
     * @param ?list<PasswordChangeConstraint> $authorization
     * @param ?list<PasswordChangeConstraint> $safeModify
     * @param ?list<PasswordChangeConstraint> $operation
     */
    public function __construct(
        array $constraints = [],
        ?array $authorization = null,
        ?array $safeModify = null,
        ?array $operation = null,
    ) {
        if ($authorization === null && $safeModify === null && $operation === null) {
            $authStage = [];
            $safeStage = [];
            $opStage = [];
            $valueStage = [];

            foreach ($constraints as $constraint) {
                match (true) {
                    $constraint instanceof AllowUserChangeConstraint => $authStage[] = $constraint,
                    $constraint instanceof SafeModifyConstraint => $safeStage[] = $constraint,
                    $constraint instanceof MinAgeConstraint => $opStage[] = $constraint,
                    default => $valueStage[] = $constraint,
                };
            }

            $this->allConstraints = $constraints;
            $this->authorizationConstraints = $authStage;
            $this->safeModifyConstraints = $safeStage;
            $this->operationConstraints = $opStage;
            $this->valueConstraints = $valueStage;

            return;
        }

        $this->authorizationConstraints = $authorization ?? [];
        $this->safeModifyConstraints = $safeModify ?? [];
        $this->operationConstraints = $operation ?? [];
        $this->valueConstraints = $constraints;
        $this->allConstraints = [
            ...$this->authorizationConstraints,
            ...$this->safeModifyConstraints,
            ...$this->operationConstraints,
            ...$this->valueConstraints,
        ];
    }

    /**
     * Builds a chain with constraints grouped by evaluation stage, in execution order.
     *
     * @param list<PasswordChangeConstraint> $authorization
     * @param list<PasswordChangeConstraint> $safeModify
     * @param list<PasswordChangeConstraint> $operation
     * @param list<PasswordChangeConstraint> $value
     */
    public static function staged(
        array $authorization = [],
        array $safeModify = [],
        array $operation = [],
        array $value = [],
    ): self {
        return new self(
            constraints: $value,
            authorization: $authorization,
            safeModify: $safeModify,
            operation: $operation,
        );
    }

    public function evaluate(PasswordChangeAttempt $attempt): PasswordPolicyOutcome
    {
        return $this->run(
            $this->allConstraints,
            $attempt,
        );
    }

    public function evaluateAuthorization(PasswordChangeAttempt $attempt): PasswordPolicyOutcome
    {
        return $this->run(
            $this->authorizationConstraints,
            $attempt,
        );
    }

    public function evaluateSafeModify(PasswordChangeAttempt $attempt): PasswordPolicyOutcome
    {
        return $this->run(
            $this->safeModifyConstraints,
            $attempt,
        );
    }

    public function evaluateOperation(PasswordChangeAttempt $attempt): PasswordPolicyOutcome
    {
        return $this->run(
            $this->operationConstraints,
            $attempt,
        );
    }

    public function evaluateValue(PasswordChangeAttempt $attempt): PasswordPolicyOutcome
    {
        return $this->run(
            $this->valueConstraints,
            $attempt,
        );
    }

    /**
     * @param list<PasswordChangeConstraint> $constraints
     */
    private function run(
        array $constraints,
        PasswordChangeAttempt $attempt,
    ): PasswordPolicyOutcome {
        foreach ($constraints as $constraint) {
            $outcome = $constraint->check($attempt);

            if ($outcome !== null) {
                return $outcome;
            }
        }

        return PasswordPolicyOutcome::allow();
    }
}
