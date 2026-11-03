<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model\Config\Source;

use DmLab\AdminSso\Model\Config\Source\NameIdFormat;
use DmLab\AdminSso\Model\Config\Source\SamlMetadataSource;
use OneLogin\Saml2\Constants;
use PHPUnit\Framework\TestCase;

class SamlSourcesTest extends TestCase
{
    /**
     * @param array<int,array{value:string,label:mixed}> $options
     * @return array<string,string>
     */
    private function flatten(array $options): array
    {
        $flat = [];
        foreach ($options as $option) {
            $flat[$option['value']] = (string)$option['label'];
        }

        return $flat;
    }

    public function testMetadataSourceOptions(): void
    {
        self::assertSame(
            ['url' => 'Metadata URL', 'xml' => 'Pasted XML'],
            $this->flatten((new SamlMetadataSource())->toOptionArray())
        );
    }

    public function testNameIdFormatOptionsAreTheSamlUrns(): void
    {
        self::assertSame(Constants::NAMEID_UNSPECIFIED, NameIdFormat::UNSPECIFIED);
        self::assertSame(Constants::NAMEID_PERSISTENT, NameIdFormat::PERSISTENT);
        self::assertSame(Constants::NAMEID_EMAIL_ADDRESS, NameIdFormat::EMAIL_ADDRESS);
        self::assertSame(
            [NameIdFormat::UNSPECIFIED, NameIdFormat::PERSISTENT, NameIdFormat::EMAIL_ADDRESS],
            array_keys($this->flatten((new NameIdFormat())->toOptionArray()))
        );
    }
}
