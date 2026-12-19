<?php

declare(strict_types=1);

namespace Seablast\Auth;

use Seablast\Seablast\Exceptions\SeablastConfigurationException;
use Seablast\Seablast\SeablastConfiguration;

/**
 * Renders the plain-text and HTML parts of a login/registration email from a configured template.
 *
 * The template is plain text with the `%URL%` placeholder.
 * - Plain text keeps the URL on its own line so that it is not glued to the surrounding sentence.
 * - HTML escapes the template, keeps line breaks, and replaces the URL with a button followed by a fallback link.
 */
class LoginEmailRenderer
{
    /** @var string Optional standalone code in the login or registration message */
    public const CODE_PLACEHOLDER = '%CODE%';
    /** @var string Placeholder for the login URL within the template */
    public const URL_PLACEHOLDER = '%URL%';

    private static function buttonColor(?SeablastConfiguration $config, string $key, string $default): string
    {
        if ($config === null) {
            return $default;
        }
        try {
            $color = $config->getString($key);
        } catch (SeablastConfigurationException $exception) {
            return $default;
        }
        return preg_match('/\A#[0-9a-fA-F]{6}\z/', $color) === 1 ? $color : $default;
    }

    /** @return string[] Message sections before substituting the URL and code. */
    private static function codeTemplate(string $template, ?string $code): array
    {
        if ($code === null) {
            $template = (string) preg_replace('/^[ \t]*%CODE%[ \t]*(?:\r?\n|\z)/m', '', $template);
            return [str_replace(self::CODE_PLACEHOLDER, '', $template)];
        }
        if (strpos($template, self::CODE_PLACEHOLDER) === false) {
            $instructions = "\n\nV prohlížeči, ve kterém jste o přihlášení požádali, můžete zadat kód:"
                . "\n\n%CODE%\n\nOdkaz i kód platí 15 minut. Přihlášení lze dokončit pouze jednou.";
            $position = strpos($template, self::URL_PLACEHOLDER);
            $offset = $position === false ? strlen($template) : $position + strlen(self::URL_PLACEHOLDER);
            $closing = ltrim((string) substr($template, $offset));
            $template = substr($template, 0, $offset) . $instructions;
            if ($closing !== '') {
                return [$template, $closing];
            }
        }
        return [$template];
    }

    /**
     * HTML part (multipart/alternative counterpart of plainText()).
     *
     * @param string $template Plain-text template with the %URL% placeholder
     * @param string $url Login URL
     * @param string $buttonLabel Text of the button
     * @return string
     */
    public static function html(
        string $template,
        string $url,
        string $buttonLabel,
        ?string $code = null,
        ?SeablastConfiguration $configuration = null
    ): string {
        $background = self::buttonColor($configuration, AuthConstant::BUTTON_EMAIL_BACKGROUND_COLOR, '#1a73e8');
        $color = self::buttonColor($configuration, AuthConstant::BUTTON_EMAIL_TEXT_COLOR, '#ffffff');
        $escapedUrl = htmlspecialchars($url, ENT_QUOTES, 'UTF-8');
        $button = '<table role="presentation" border="0" cellspacing="0" cellpadding="0"><tr>'
            . '<td bgcolor="' . $background . '" style="border-radius:6px;background-color:' . $background . ';">'
            . '<a href="' . $escapedUrl . '" target="_blank" style="display:inline-block;padding:14px 24px;'
            . 'font-family:Arial,Helvetica,sans-serif;font-size:16px;font-weight:bold;line-height:1.25;'
            . 'color:' . $color . ';text-decoration:none;'
            . 'background-color:' . $background . ';border-radius:6px;">'
            . htmlspecialchars($buttonLabel, ENT_QUOTES, 'UTF-8') . '</a></td></tr></table>'
            . '<p style="margin:16px 0;word-break:break-all;overflow-wrap:anywhere;">'
            . '<a href="' . $escapedUrl . '" style="color:#174ea6;font-size:16px;word-break:break-all;'
            . 'text-decoration:underline;">' . $escapedUrl . '</a></p>';
        $divider = '<hr style="border:0;border-top:1px solid #d1d5db;margin:24px 0;">';
        $sections = [];
        foreach (self::codeTemplate($template, $code) as $section) {
            $body = '';
            foreach (explode(self::URL_PLACEHOLDER, $section) as $index => $part) {
                if ($index > 0) {
                    $body .= $button;
                    if (trim($part) !== '') {
                        $body .= $divider;
                    }
                }
                foreach (explode(self::CODE_PLACEHOLDER, $part) as $block => $text) {
                    if ($block > 0 && $code !== null) {
                        $body .= '<p style="margin:16px 0;padding:16px;background-color:#f3f4f6;color:#111827;'
                            . 'border-radius:6px;text-align:center;font-family:Courier,monospace;'
                            . 'font-size:30px;font-weight:bold;line-height:1.3;'
                            . 'letter-spacing:3px;">'
                            . htmlspecialchars(EmailLoginCode::format($code), ENT_QUOTES, 'UTF-8') . '</p>';
                    }
                    if (trim($text) !== '') {
                        $body .= '<p>' . self::paragraphs(trim($text)) . '</p>';
                    }
                }
            }
            $sections[] = $body;
        }
        return '<!DOCTYPE html>' . PHP_EOL
            . '<html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width"></head>'
            . '<body style="margin:0;background-color:#ffffff;">'
            . '<!--[if mso]><table role="presentation" width="600" align="center"><tr><td><![endif]-->'
            . '<table role="presentation" width="100%" align="center" cellpadding="0" cellspacing="0" border="0"'
            . ' style="max-width:600px;table-layout:fixed;margin:0 auto;"><tr>'
            . '<td style="padding:16px 20px;background-color:#ffffff;color:#202124;'
            . 'font-family:Arial,Helvetica,sans-serif;font-size:16px;line-height:1.6;">'
            . implode($divider, $sections) . '</td></tr></table>'
            . '<!--[if mso]></td></tr></table><![endif]--></body></html>' . PHP_EOL;
    }

    /**
     * Converts plain text into HTML: blank lines separate paragraphs, single newlines become <br>.
     *
     * @param string $text
     * @return string
     */
    private static function paragraphs(string $text): string
    {
        $escaped = htmlspecialchars(str_replace(["\r\n", "\r"], "\n", $text), ENT_QUOTES, 'UTF-8');
        $escaped = (string) preg_replace('/\n{2,}/', "\0", $escaped);
        return str_replace(["\n", "\0"], ['<br>' . PHP_EOL, '</p>' . PHP_EOL . '<p>'], $escaped);
    }

    /**
     * Plain-text part with the URL on its own line.
     *
     * @param string $template Plain-text template with the %URL% placeholder
     * @param string $url Login URL
     * @return string
     */
    public static function plainText(string $template, string $url, ?string $code = null): string
    {
        $template = implode("\n\n", self::codeTemplate($template, $code));
        if ($code !== null) {
            $template = str_replace(self::CODE_PLACEHOLDER, EmailLoginCode::format($code), $template);
        }
        $parts = explode(self::URL_PLACEHOLDER, $template);
        $result = '';
        foreach ($parts as $index => $part) {
            if ($index > 0) {
                $part = ltrim($part, " \t");
                $result .= $url . (preg_match('/^\R/', $part) === 1 || $part === '' ? '' : "\n");
            }
            if ($index < count($parts) - 1) {
                $part = rtrim($part, " \t");
                $part .= ($part === '' || preg_match('/\R$/', $part) === 1) ? '' : "\n";
            }
            $result .= $part;
        }
        return $result;
    }
}
