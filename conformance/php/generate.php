<?php

// Runs every case in ../cases through egulias/email-validator (and illuminate/validation for
// Laravel email rule cases) and writes ../fixtures/<group>.json with a provenance header.

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Egulias\EmailValidator\EmailLexer;
use Egulias\EmailValidator\EmailParser;
use Egulias\EmailValidator\EmailValidator;
use Egulias\EmailValidator\MessageIDParser;
use Egulias\EmailValidator\Result\InvalidEmail;
use Egulias\EmailValidator\Result\MultipleErrors;
use Egulias\EmailValidator\Result\Reason\Reason;
use Egulias\EmailValidator\Validation\DNSCheckValidation;
use Egulias\EmailValidator\Validation\DNSGetRecordWrapper;
use Egulias\EmailValidator\Validation\DNSRecords;
use Egulias\EmailValidator\Validation\EmailValidation;
use Egulias\EmailValidator\Validation\Exception\EmptyValidationList;
use Egulias\EmailValidator\Validation\Extra\SpoofCheckValidation;
use Egulias\EmailValidator\Validation\MessageIDValidation;
use Egulias\EmailValidator\Validation\MultipleValidationWithAnd;
use Egulias\EmailValidator\Validation\NoRFCWarningsValidation;
use Egulias\EmailValidator\Validation\RFCValidation;
use Egulias\EmailValidator\Warning\Warning;
use Illuminate\Container\Container;
use Illuminate\Translation\ArrayLoader;
use Illuminate\Translation\Translator;
use Illuminate\Validation\Concerns\FilterEmailValidation;
use Illuminate\Validation\Factory as ValidationFactory;

final class FakeDnsGetRecordWrapper extends DNSGetRecordWrapper
{
    /** @var array<string, array<string, mixed>> */
    private array $zones;

    /** @var list<array{host: string, type: string}> */
    public array $queries = [];

    /** @param array<string, array<string, mixed>> $zones */
    public function __construct(array $zones)
    {
        $this->zones = $zones;
    }

    public function getRecords(string $host, int $type): DNSRecords
    {
        $typeLabel = match ($type) {
            DNS_A + DNS_MX => 'A+MX',
            DNS_AAAA => 'AAAA',
            DNS_MX => 'MX',
            DNS_A => 'A',
            default => (string) $type,
        };
        $this->queries[] = ['host' => $host, 'type' => $typeLabel];

        $zone = $this->zones[$host] ?? [];
        if ($type === (DNS_A + DNS_MX)) {
            $withError = (bool) ($zone['a_mx_error'] ?? false);
            $records = $zone['a_mx'] ?? [];
            return new DNSRecords($records, $withError);
        }
        if ($type === DNS_AAAA) {
            $withError = (bool) ($zone['aaaa_error'] ?? false);
            $records = $zone['aaaa'] ?? [];
            return new DNSRecords($records, $withError);
        }

        return new DNSRecords([], false);
    }
}

final class ConfigurableFakeDnsValidation extends DNSCheckValidation
{
    public static ?FakeDnsGetRecordWrapper $wrapper = null;

    public function __construct()
    {
        parent::__construct(self::$wrapper ?? new FakeDnsGetRecordWrapper([]));
    }
}

/** @param Warning[] $warnings */
function formatWarnings(array $warnings): array
{
    $out = [];
    foreach ($warnings as $codeKey => $warning) {
        $shortName = (new ReflectionClass($warning))->getShortName();
        $out[] = [
            'name' => $shortName,
            'code' => (int) ($warning::CODE ?: $codeKey),
            'rfc_number' => $warning->RFCNumber(),
            'message' => $warning->message(),
        ];
    }
    usort($out, static fn (array $a, array $b): int => [$a['code'], $a['name'], $a['message']] <=> [$b['code'], $b['name'], $b['message']]);
    return $out;
}

function formatReason(Reason $reason): array
{
    return [
        'name' => (new ReflectionClass($reason))->getShortName(),
        'code' => $reason->code(),
        'description' => $reason->description(),
    ];
}

function formatError(?InvalidEmail $error): ?array
{
    if ($error === null) {
        return null;
    }

    $result = [
        'kind' => (new ReflectionClass($error))->getShortName(),
        'reason' => formatReason($error->reason()),
        'code' => $error->code(),
        'description' => $error->description(),
    ];

    if ($error instanceof MultipleErrors) {
        $reasons = [];
        foreach ($error->getReasons() as $reason) {
            $reasons[] = formatReason($reason);
        }
        $result['reasons'] = $reasons;
    }

    return $result;
}

/**
 * @param array<string, mixed> $spec
 */
function buildValidation(array $spec, ?FakeDnsGetRecordWrapper &$dnsWrapper): EmailValidation
{
    $kind = $spec['kind'];
    return match ($kind) {
        'rfc' => new RFCValidation(),
        'no_rfc_warnings' => new NoRFCWarningsValidation(),
        'message_id' => new MessageIDValidation(),
        'spoof' => new SpoofCheckValidation(),
        'filter' => new FilterEmailValidation(),
        'filter_unicode' => FilterEmailValidation::unicode(),
        'dns' => (static function () use ($spec, &$dnsWrapper): DNSCheckValidation {
            $dnsWrapper = new FakeDnsGetRecordWrapper($spec['zones'] ?? []);
            return new DNSCheckValidation($dnsWrapper);
        })(),
        default => throw new InvalidArgumentException("unknown validation kind {$kind}"),
    };
}

/** @param array<string, mixed> $case */
function dispatch(array $case): mixed
{
    $fn = $case['fn'];
    $email = $case['email'] ?? null;

    if ($fn === 'rfc') {
        $validator = new EmailValidator();
        $valid = $validator->isValid($email, new RFCValidation());

        $parser = new EmailParser(new EmailLexer());
        $parser->parse($email);

        return [
            'valid' => $valid,
            'has_warnings' => $validator->hasWarnings(),
            'warnings' => formatWarnings($validator->getWarnings()),
            'error' => formatError($validator->getError()),
            'local_part' => $parser->getLocalPart(),
            'domain_part' => $parser->getDomainPart(),
        ];
    }

    if ($fn === 'strict') {
        $validator = new EmailValidator();
        $valid = $validator->isValid($email, new NoRFCWarningsValidation());

        return [
            'valid' => $valid,
            'has_warnings' => $validator->hasWarnings(),
            'warnings' => formatWarnings($validator->getWarnings()),
            'error' => formatError($validator->getError()),
        ];
    }

    if ($fn === 'message_id') {
        $validator = new EmailValidator();
        $valid = $validator->isValid($email, new MessageIDValidation());

        $parser = new MessageIDParser(new EmailLexer());
        $parser->parse($email);

        return [
            'valid' => $valid,
            'has_warnings' => $validator->hasWarnings(),
            'warnings' => formatWarnings($validator->getWarnings()),
            'error' => formatError($validator->getError()),
            'left_part' => $parser->getLeftPart(),
            'right_part' => $parser->getRightPart(),
        ];
    }

    if ($fn === 'spoof') {
        $validator = new EmailValidator();
        $valid = $validator->isValid($email, new SpoofCheckValidation());

        return [
            'valid' => $valid,
            'has_warnings' => $validator->hasWarnings(),
            'warnings' => formatWarnings($validator->getWarnings()),
            'error' => formatError($validator->getError()),
        ];
    }

    if ($fn === 'dns') {
        $wrapper = new FakeDnsGetRecordWrapper($case['zones'] ?? []);
        $validator = new EmailValidator();
        $valid = $validator->isValid($email, new DNSCheckValidation($wrapper));

        return [
            'valid' => $valid,
            'has_warnings' => $validator->hasWarnings(),
            'warnings' => formatWarnings($validator->getWarnings()),
            'error' => formatError($validator->getError()),
            'queries' => $wrapper->queries,
        ];
    }

    if ($fn === 'multiple') {
        $mode = match ($case['mode'] ?? 'allow_all_errors') {
            'allow_all_errors' => MultipleValidationWithAnd::ALLOW_ALL_ERRORS,
            'stop_on_error' => MultipleValidationWithAnd::STOP_ON_ERROR,
            default => throw new InvalidArgumentException("unknown multiple mode"),
        };

        $dnsWrapper = null;
        $validations = [];
        foreach ($case['validations'] as $spec) {
            $validations[] = buildValidation($spec, $dnsWrapper);
        }

        try {
            $multi = new MultipleValidationWithAnd($validations, $mode);
        } catch (EmptyValidationList $e) {
            return [
                'exception' => 'EmptyValidationList',
                'message' => $e->getMessage(),
            ];
        }

        $validator = new EmailValidator();
        $valid = $validator->isValid($email, $multi);

        $out = [
            'valid' => $valid,
            'has_warnings' => $validator->hasWarnings(),
            'warnings' => formatWarnings($validator->getWarnings()),
            'error' => formatError($validator->getError()),
        ];
        if ($dnsWrapper !== null) {
            $out['queries'] = $dnsWrapper->queries;
        }
        return $out;
    }

    if ($fn === 'laravel_email_rule') {
        $container = new Container();
        Container::setInstance($container);
        $container->bind(EmailValidator::class, static fn (): EmailValidator => new EmailValidator());

        $loader = new ArrayLoader();
        $translator = new Translator($loader, 'en');
        $factory = new ValidationFactory($translator, $container);

        $modes = $case['modes'] ?? [];
        $mappedModes = [];
        $dnsWrapper = null;
        foreach ($modes as $m) {
            if ($m === 'dns') {
                $dnsWrapper = new FakeDnsGetRecordWrapper($case['zones'] ?? []);
                ConfigurableFakeDnsValidation::$wrapper = $dnsWrapper;
                $mappedModes[] = ConfigurableFakeDnsValidation::class;
            } else {
                $mappedModes[] = $m;
            }
        }

        $rule = $mappedModes === [] ? 'email' : 'email:' . implode(',', $mappedModes);
        $rules = ($case['nullable'] ?? false) ? ['nullable', $rule] : [$rule];
        $data = ($case['missing'] ?? false) ? [] : ['email' => $case['value']];
        $v = $factory->make($data, ['email' => $rules]);
        $valid = $v->passes();

        ConfigurableFakeDnsValidation::$wrapper = null;

        $out = ['valid' => $valid];
        if ($dnsWrapper !== null) {
            $out['queries'] = $dnsWrapper->queries;
        }
        return $out;
    }

    throw new InvalidArgumentException("unknown fn {$fn}");
}

$casesDir = dirname(__DIR__) . '/cases';
$outDir = dirname(__DIR__) . '/fixtures';
@mkdir($outDir, 0o755, true);

$installed = json_decode((string) file_get_contents(__DIR__ . '/vendor/composer/installed.json'), true, flags: JSON_THROW_ON_ERROR);
$versions = [];
foreach ($installed['packages'] ?? $installed as $package) {
    $versions[$package['name']] = $package['version'];
}
ksort($versions);

$caseFiles = glob($casesDir . '/*.json') ?: [];
sort($caseFiles);

foreach ($caseFiles as $file) {
    $group = basename($file, '.json');
    $cases = json_decode((string) file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
    $out = [];
    foreach ($cases['cases'] as $case) {
        $out[] = ['id' => $case['id'], 'out' => dispatch($case)];
    }
    $fixture = [
        'generated_by' => [
            'generator' => 'conformance/php/generate.php',
            'php' => PHP_VERSION,
            'icu' => INTL_ICU_VERSION,
            'unicode' => IntlChar::UNICODE_VERSION,
            'packages' => $versions,
        ],
        'group' => $group,
        'cases' => $out,
    ];
    file_put_contents("$outDir/$group.json", json_encode($fixture, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n");
}
