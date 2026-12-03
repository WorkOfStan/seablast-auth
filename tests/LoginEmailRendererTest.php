<?php

declare(strict_types=1);

namespace Seablast\Auth\Tests;

use PHPUnit\Framework\TestCase;
use Seablast\Auth\LoginEmailRenderer;

class LoginEmailRendererTest extends TestCase
{
    /** @var string */
    private const URL = 'https://example.com/user?token=abc&returnUrl=%2Fbook%3Fid%3D1';

    public function testHtmlContainsEscapedButtonAndFallbackLink(): void
    {
        $html = LoginEmailRenderer::html(
            "Hello <b>,\nclick %URL%\n\nBye & thanks.",
            self::URL,
            'Log "in"'
        );
        $escapedUrl = 'https://example.com/user?token=abc&amp;returnUrl=%2Fbook%3Fid%3D1';
        $this->assertSame(2, substr_count($html, 'href="' . $escapedUrl . '"'));
        $this->assertStringContainsString('>Log &quot;in&quot;</a>', $html);
        $this->assertStringContainsString('Hello &lt;b&gt;,<br>', $html);
        $this->assertStringContainsString('<p>Bye &amp; thanks.</p>', $html);
        $this->assertStringNotContainsString('%URL%', $html);
        $this->assertStringNotContainsString('<p></p>', $html);
        $this->assertStringNotContainsString('</p><br>', $html);
    }

    public function testPlainTextPutsUrlOnItsOwnLine(): void
    {
        $this->assertSame(
            "Hello,\nclick the link\n" . self::URL . "\n\nBye.",
            LoginEmailRenderer::plainText("Hello,\nclick the link %URL%\n\nBye.", self::URL)
        );
        $this->assertSame(
            "Activate:\n" . self::URL . "\nthen enjoy.",
            LoginEmailRenderer::plainText('Activate: %URL% then enjoy.', self::URL)
        );
        $this->assertSame(self::URL, LoginEmailRenderer::plainText('%URL%', self::URL));
        $this->assertSame("Line\n" . self::URL . "\n", LoginEmailRenderer::plainText("Line\n%URL%\n", self::URL));
    }

    public function testTemplateWithoutPlaceholderIsKept(): void
    {
        $this->assertSame('No link.', LoginEmailRenderer::plainText('No link.', self::URL));
    }
}
