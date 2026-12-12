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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write\Operation;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Auth\HashCostCeiling;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\EntryUpdateCapture;
use FreeDSx\Ldap\Server\Backend\Write\Operation\PasswordDeleteResolver;
use FreeDSx\Ldap\Server\Backend\Write\PasswordDeleteCapture;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Config\PasswordHashLimits;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Backend\Auth\CountingPasswordStorageService;

use function str_repeat;

final class PasswordDeleteResolverTest extends TestCase
{
    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private PasswordStorageService $passwordStorage;

    private PasswordDeleteResolver $subject;

    protected function setUp(): void
    {
        $this->passwordStorage = $this->serviceFor(PasswordStorage::ssha());
        $this->subject = new PasswordDeleteResolver($this->passwordStorage);
    }

    /**
     * @return array<string, array{PasswordStorage}>
     */
    public static function storageProvider(): array
    {
        return [
            'bcrypt' => [PasswordStorage::bcrypt(4)],
            'ssha' => [PasswordStorage::ssha()],
            'cleartext' => [PasswordStorage::clear()],
        ];
    }

    #[DataProvider('storageProvider')]
    public function test_a_self_delete_names_the_stored_value_its_cleartext_verifies(PasswordStorage $storage): void
    {
        $stored = $this->serviceFor($storage)->encode('old-secret');

        $resolved = $this->subject->resolve(
            $this->modify(Change::delete(
                'userPassword',
                'old-secret',
            )),
            [$stored],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            [$stored],
            $resolved->changes[0]->getAttribute()->getValues(),
        );
    }

    public function test_a_delete_on_another_entry_is_left_as_sent(): void
    {
        $command = $this->modify(Change::delete(
            'userPassword',
            'old-secret',
        ));

        $resolved = $this->subject->resolve(
            $command,
            [$this->passwordStorage->encode('old-secret')],
            $this->contextOf(self::ADMIN_DN),
        );

        self::assertSame(
            $command,
            $resolved,
        );
    }

    public function test_a_stored_value_named_exactly_is_kept_beside_a_cleartext_that_resolves(): void
    {
        $first = $this->passwordStorage->encode('a-secret');
        $second = $this->passwordStorage->encode('b-secret');

        $resolved = $this->subject->resolve(
            $this->modify(Change::delete(
                'userPassword',
                $first,
                'b-secret',
            )),
            [$first, $second],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            [$first, $second],
            $resolved->changes[0]->getAttribute()->getValues(),
        );
    }

    public function test_a_cleartext_names_only_the_stored_value_it_verifies(): void
    {
        $first = $this->passwordStorage->encode('a-secret');

        $resolved = $this->subject->resolve(
            $this->modify(Change::delete(
                'userPassword',
                'a-secret',
            )),
            [$first, $this->passwordStorage->encode('b-secret')],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            [$first],
            $resolved->changes[0]->getAttribute()->getValues(),
        );
    }

    public function test_checking_stops_at_the_first_value_naming_nothing(): void
    {
        $passwordStorage = new CountingPasswordStorageService(PasswordStorage::ssha());
        $command = $this->modify(Change::delete(
            'userPassword',
            'wrong-secret',
            'a-secret',
        ));

        $resolved = (new PasswordDeleteResolver($passwordStorage))->resolve(
            $command,
            [$passwordStorage->encode('a-secret'), $passwordStorage->encode('b-secret')],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            $command,
            $resolved,
        );
        self::assertSame(
            2,
            $passwordStorage->verifications(),
        );
    }

    public function test_more_values_than_stored_passwords_are_left_as_sent_without_a_check(): void
    {
        $passwordStorage = new CountingPasswordStorageService(PasswordStorage::bcrypt(4));
        $password = str_repeat(
            'p',
            72,
        );
        $command = $this->modify(Change::delete(
            'userPassword',
            $password . '-one',
            $password . '-two',
        ));

        $resolved = (new PasswordDeleteResolver($passwordStorage))->resolve(
            $command,
            [$passwordStorage->encode($password)],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            $command,
            $resolved,
        );
        self::assertSame(
            0,
            $passwordStorage->verifications(),
        );
    }

    public function test_a_delete_after_a_value_the_modify_sets_is_left_as_sent(): void
    {
        $resolved = $this->subject->resolve(
            $this->modify(
                Change::add(
                    'userPassword',
                    'new-secret',
                ),
                Change::delete(
                    'userPassword',
                    'old-secret',
                ),
            ),
            [$this->passwordStorage->encode('old-secret')],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            ['old-secret'],
            $resolved->changes[1]->getAttribute()->getValues(),
        );
    }

    public function test_a_value_naming_nothing_leaves_every_delete_as_sent(): void
    {
        $command = $this->modify(
            Change::delete(
                'userPassword',
                'wrong-secret',
            ),
            Change::delete(
                'userPassword',
                'old-secret',
            ),
        );

        $resolved = $this->subject->resolve(
            $command,
            [$this->passwordStorage->encode('old-secret')],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            $command,
            $resolved,
        );
    }

    public function test_the_other_changes_keep_their_place_and_the_sent_change_its_values(): void
    {
        $mail = Change::replace(
            'mail',
            'user@foo.bar',
        );
        $delete = Change::delete(
            'userPassword',
            'old-secret',
        );
        $add = Change::add(
            'userPassword',
            'new-secret',
        );
        $stored = $this->passwordStorage->encode('old-secret');

        $resolved = $this->subject->resolve(
            $this->modify(
                $mail,
                $delete,
                $add,
            ),
            [$stored],
            $this->contextOf(self::USER_DN),
        );

        self::assertSame(
            [$mail, $add],
            [$resolved->changes[0], $resolved->changes[2]],
        );
        self::assertSame(
            [$stored],
            $resolved->changes[1]->getAttribute()->getValues(),
        );
        self::assertSame(
            ['old-secret'],
            $delete->getAttribute()->getValues(),
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function wrongDeleteValueProvider(): array
    {
        return [
            'cleartext guess' => ['wrong-secret'],
            'clear-prefixed guess' => ['{CLEAR}wrong-secret'],
            'ssha-prefixed guess' => ['{SSHA}wrong-hash'],
        ];
    }

    #[DataProvider('wrongDeleteValueProvider')]
    public function test_capture_records_failure_for_wrong_cleartext_and_scheme_prefixed_values(string $guess): void
    {
        $capture = new PasswordDeleteCapture();

        $this->subject->resolve(
            $this->modify(Change::delete(
                'userPassword',
                $guess,
            )),
            [$this->passwordStorage->encode('old-secret')],
            $this->contextOf(self::USER_DN)->withPasswordDeleteCapture($capture),
        );

        self::assertTrue($capture->hasFailed());
    }

    public function test_capture_remains_unfailed_when_cleartext_matches(): void
    {
        $capture = new PasswordDeleteCapture();

        $this->subject->resolve(
            $this->modify(Change::delete(
                'userPassword',
                'old-secret',
            )),
            [$this->passwordStorage->encode('old-secret')],
            $this->contextOf(self::USER_DN)->withPasswordDeleteCapture($capture),
        );

        self::assertFalse($capture->hasFailed());
    }

    public function test_capture_remains_unfailed_for_another_identity(): void
    {
        $capture = new PasswordDeleteCapture();

        $this->subject->resolve(
            $this->modify(Change::delete(
                'userPassword',
                'wrong-secret',
            )),
            [$this->passwordStorage->encode('old-secret')],
            $this->contextOf(self::ADMIN_DN)->withPasswordDeleteCapture($capture),
        );

        self::assertFalse($capture->hasFailed());
    }

    public function test_capture_remains_unfailed_for_empty_delete_all(): void
    {
        $capture = new PasswordDeleteCapture();

        $this->subject->resolve(
            $this->modify(Change::delete('userPassword')),
            [$this->passwordStorage->encode('old-secret')],
            $this->contextOf(self::USER_DN)->withPasswordDeleteCapture($capture),
        );

        self::assertFalse($capture->hasFailed());
    }

    public function test_capture_records_failure_when_more_values_than_stored(): void
    {
        $capture = new PasswordDeleteCapture();

        $this->subject->resolve(
            $this->modify(Change::delete(
                'userPassword',
                'guess-one',
                'guess-two',
            )),
            [$this->passwordStorage->encode('old-secret')],
            $this->contextOf(self::USER_DN)->withPasswordDeleteCapture($capture),
        );

        self::assertTrue($capture->hasFailed());
    }

    public function test_resolve_resets_capture_before_retrying(): void
    {
        $capture = new PasswordDeleteCapture();
        $capture->markFailed();

        $this->subject->resolve(
            $this->modify(Change::delete(
                'userPassword',
                'old-secret',
            )),
            [$this->passwordStorage->encode('old-secret')],
            $this->contextOf(self::USER_DN)->withPasswordDeleteCapture($capture),
        );

        self::assertFalse($capture->hasFailed());
    }

    public function test_write_context_preserves_password_delete_capture_across_context_copies(): void
    {
        $capture = new PasswordDeleteCapture();
        $context = $this->contextOf(self::USER_DN)
            ->withPasswordDeleteCapture($capture)
            ->withUpdateCapture(new EntryUpdateCapture('pwdAccountLockedTime'))
            ->withoutControlEvaluator();

        self::assertSame(
            $capture,
            $context->passwordDeleteCapture(),
        );
    }

    public function test_replace_on_option_does_not_suppress_capture_for_untagged_password_delete(): void
    {
        $capture = new PasswordDeleteCapture();

        $this->subject->resolve(
            $this->modify(
                Change::replace('userPassword;binary'),
                Change::delete(
                    'userPassword',
                    'wrong-secret',
                ),
            ),
            [$this->passwordStorage->encode('old-secret')],
            $this->contextOf(self::USER_DN)->withPasswordDeleteCapture($capture),
        );

        self::assertTrue($capture->hasFailed());
    }

    public function test_non_leading_delete_of_unknown_value_after_add_marks_capture_failed(): void
    {
        $capture = new PasswordDeleteCapture();

        $this->subject->resolve(
            $this->modify(
                Change::add(
                    'userPassword',
                    'fresh-secret',
                ),
                Change::delete(
                    'userPassword',
                    '{CLEAR}wrong-secret',
                ),
            ),
            ['{CLEAR}old-secret'],
            $this->contextOf(self::USER_DN)->withPasswordDeleteCapture($capture),
        );

        self::assertTrue($capture->hasFailed());
    }

    public function test_non_leading_delete_of_just_added_value_leaves_capture_unfailed(): void
    {
        $capture = new PasswordDeleteCapture();

        $this->subject->resolve(
            $this->modify(
                Change::add(
                    'userPassword',
                    'fresh-secret',
                ),
                Change::delete(
                    'userPassword',
                    'fresh-secret',
                ),
            ),
            ['{CLEAR}old-secret'],
            $this->contextOf(self::USER_DN)->withPasswordDeleteCapture($capture),
        );

        self::assertFalse($capture->hasFailed());
    }

    public function test_delete_after_replace_on_same_description_leaves_capture_unfailed(): void
    {
        $capture = new PasswordDeleteCapture();

        $this->subject->resolve(
            $this->modify(
                Change::replace(
                    'userPassword',
                    'fresh-secret',
                ),
                Change::delete(
                    'userPassword',
                    'wrong-secret',
                ),
            ),
            ['{CLEAR}old-secret'],
            $this->contextOf(self::USER_DN)->withPasswordDeleteCapture($capture),
        );

        self::assertFalse($capture->hasFailed());
    }

    public function test_delete_on_absent_option_leaves_capture_unfailed(): void
    {
        $capture = new PasswordDeleteCapture();

        $this->subject->resolve(
            $this->modify(Change::delete(
                'userPassword;binary',
                'wrong-secret',
            )),
            [$this->passwordStorage->encode('old-secret')],
            $this->contextOf(self::USER_DN)->withPasswordDeleteCapture($capture),
        );

        self::assertFalse($capture->hasFailed());
    }

    public function test_empty_add_before_delete_leaves_capture_unfailed(): void
    {
        $capture = new PasswordDeleteCapture();

        $this->subject->resolve(
            $this->modify(
                Change::add('userPassword'),
                Change::delete(
                    'userPassword',
                    'wrong-secret',
                ),
            ),
            ['{CLEAR}old-secret'],
            $this->contextOf(self::USER_DN)->withPasswordDeleteCapture($capture),
        );

        self::assertFalse($capture->hasFailed());
    }

    public function test_delete_after_leading_delete_removed_only_stored_value_leaves_capture_unfailed(): void
    {
        $capture = new PasswordDeleteCapture();

        $this->subject->resolve(
            $this->modify(
                Change::delete(
                    'userPassword',
                    'old-secret',
                ),
                Change::add(
                    'userPassword',
                    'fresh-secret',
                ),
                Change::delete(
                    'userPassword',
                    'typo',
                ),
            ),
            [$this->passwordStorage->encode('old-secret')],
            $this->contextOf(self::USER_DN)->withPasswordDeleteCapture($capture),
        );

        self::assertFalse($capture->hasFailed());
    }

    public function test_delete_after_leading_delete_with_remaining_stored_value_marks_capture_failed(): void
    {
        $capture = new PasswordDeleteCapture();

        $this->subject->resolve(
            $this->modify(
                Change::delete(
                    'userPassword',
                    'first-secret',
                ),
                Change::add(
                    'userPassword',
                    'fresh-secret',
                ),
                Change::delete(
                    'userPassword',
                    '{CLEAR}wrong',
                ),
            ),
            [
                $this->passwordStorage->encode('first-secret'),
                '{CLEAR}second-secret',
            ],
            $this->contextOf(self::USER_DN)->withPasswordDeleteCapture($capture),
        );

        self::assertTrue($capture->hasFailed());
    }

    public function test_delete_after_non_leading_delete_removed_only_stored_value_leaves_capture_unfailed(): void
    {
        $capture = new PasswordDeleteCapture();

        $this->subject->resolve(
            $this->modify(
                Change::add(
                    'userPassword',
                    'fresh-secret',
                ),
                Change::delete(
                    'userPassword',
                    '{CLEAR}old-secret',
                ),
                Change::delete(
                    'userPassword',
                    'typo',
                ),
            ),
            ['{CLEAR}old-secret'],
            $this->contextOf(self::USER_DN)->withPasswordDeleteCapture($capture),
        );

        self::assertFalse($capture->hasFailed());
    }

    public function test_failure_on_second_option_preserves_resolution_of_first_description(): void
    {
        $first = $this->passwordStorage->encode('first-secret');
        $second = $this->passwordStorage->encode('second-secret');
        $capture = new PasswordDeleteCapture();

        $resolved = $this->subject->resolve(
            $this->modify(
                Change::delete(
                    'userPassword',
                    'first-secret',
                ),
                Change::delete(
                    'userPassword;x-alt',
                    'wrong-secret',
                ),
            ),
            [$first, $second],
            $this->contextOf(self::USER_DN)->withPasswordDeleteCapture($capture),
            [
                'userpassword' => [$first],
                'userpassword;x-alt' => [$second],
            ],
        );

        self::assertSame(
            [$first],
            $resolved->changes[0]->getAttribute()->getValues(),
        );
        self::assertTrue($capture->hasFailed());
    }

    private function modify(Change ...$changes): UpdateCommand
    {
        return new UpdateCommand(
            new Dn(self::USER_DN),
            $changes,
        );
    }

    private function contextOf(string $dn): WriteContext
    {
        return new WriteContext(
            BindToken::fromDn($dn),
            new ControlBag(),
        );
    }

    private function serviceFor(PasswordStorage $storage): PasswordStorageService
    {
        return new PasswordStorageService(
            $storage,
            new HashCostCeiling(
                new PasswordHashLimits(),
                $storage,
            ),
        );
    }
}
