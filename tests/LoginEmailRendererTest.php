<?php

declare(strict_types=1);

namespace Seablast\Auth\Tests;

use PHPUnit\Framework\TestCase;
use Seablast\Auth\AuthConstant;
use Seablast\Auth\LoginEmailRenderer;
use Seablast\Seablast\SeablastConfiguration;

class LoginEmailRendererTest extends TestCase
{
    /** @var string */
    private const URL = 'https://example.com/user?token=abc&returnUrl=%2Fbook%3Fid%3D1';

    public function testButtonColorsAreValidatedIndependently(): void
    {
        $config = new SeablastConfiguration();
        $html = LoginEmailRenderer::html('%URL%', self::URL, 'Login', null, $config);
        $this->assertStringContainsString('bgcolor="#1a73e8"', $html);
        $this->assertStringContainsString(';color:#ffffff;', $html);

        $config->setString(AuthConstant::BUTTON_EMAIL_BACKGROUND_COLOR, '#164E63')
            ->setString(AuthConstant::BUTTON_EMAIL_TEXT_COLOR, '#efEfEf');
        $html = LoginEmailRenderer::html('%URL%', self::URL, 'Login', null, $config);
        $this->assertStringContainsString('background-color:#164E63;', $html);
        $this->assertStringContainsString(';color:#efEfEf;', $html);

        $config->setString(AuthConstant::BUTTON_EMAIL_BACKGROUND_COLOR, '#123456;display:none');
        $html = LoginEmailRenderer::html('%URL%', self::URL, 'Login', null, $config);
        $this->assertStringNotContainsString('display:none', $html);
        $this->assertStringContainsString('bgcolor="#1a73e8"', $html);
        $this->assertStringContainsString(';color:#efEfEf;', $html);
    }

    public function testCustomCodeAndLongUrlRemainSelectable(): void
    {
        $url = self::URL . str_repeat('a', 500);
        $html = LoginEmailRenderer::html("Open %URL%\n\nYour code:\n%CODE%\n\nBye.", $url, 'Login', '01234567');
        $escaped = htmlspecialchars($url, ENT_QUOTES, 'UTF-8');
        $this->assertSame(2, substr_count($html, 'href="' . $escaped . '"'));
        $this->assertStringContainsString('>' . $escaped . '</a>', $html);
        $this->assertStringContainsString('word-break:break-all', $html);
        $this->assertStringContainsString('<p>Your code:</p>', $html);
        $this->assertStringContainsString('>0123 4567</p>', $html);
        $this->assertStringNotContainsString('V prohlížeči', $html);
    }

    public function testDefaultCodeInstructionsFollowLinkBeforeClosing(): void
    {
        $template = "Login %URL%\r\n\r\nBye.";
        $text = LoginEmailRenderer::plainText($template, self::URL, '01234567');
        $this->assertStringContainsString(self::URL . "\n\nV prohlížeči", $text);
        $this->assertStringContainsString("0123 4567\n\nOdkaz", $text);
        $this->assertStringEndsWith("pouze jednou.\n\nBye.", $text);

        $html = LoginEmailRenderer::html($template, self::URL, 'Login', '01234567');
        $sections = explode('<hr ', $html);
        $this->assertCount(3, $sections);
        $this->assertStringContainsString('</a></p>', $sections[0]);
        $this->assertStringContainsString('<p>V prohlížeči', $sections[1]);
        $this->assertStringContainsString('font-size:30px;', $sections[1]);
        $this->assertStringContainsString('>0123 4567</p>', $sections[1]);
        $this->assertStringContainsString('pouze jednou.</p>', $sections[1]);
        $this->assertStringContainsString('<p>Bye.</p>', $sections[2]);
    }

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
