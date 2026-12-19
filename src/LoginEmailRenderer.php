<?php

declare(strict_types=1);

namespace Seablast\Auth;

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

    private static function codeTemplate(string $template, ?string $code): string
    {
        if ($code === null) {
            $template = (string) preg_replace('/^[ \t]*%CODE%[ \t]*(?:\r?\n|\z)/m', '', $template);
            return str_replace(self::CODE_PLACEHOLDER, '', $template);
        }
        if (strpos($template, self::CODE_PLACEHOLDER) === false) {
            $instructions = "\n\nV prohlížeči, ve kterém jste o přihlášení požádali, můžete zadat kód:"
                . "\n\n%CODE%\n\nOdkaz i kód platí 15 minut. Přihlášení lze dokončit pouze jednou.";
            $position = strpos($template, self::URL_PLACEHOLDER);
            $offset = $position === false ? strlen($template) : $position + strlen(self::URL_PLACEHOLDER);
            $closing = ltrim((string) substr($template, $offset));
            $template = substr($template, 0, $offset) . $instructions;
            if ($closing !== '') {
                $template .= "\n\n" . $closing;
            }
        }
        return str_replace(self::CODE_PLACEHOLDER, EmailLoginCode::format($code), $template);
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
        ?string $code = null
    ): string {
        $template = self::codeTemplate($template, $code);
        $escapedUrl = htmlspecialchars($url, ENT_QUOTES, 'UTF-8');
        $button = '</p>' . PHP_EOL
            . '<table role="presentation" border="0" cellspacing="0" cellpadding="0" style="margin:16px 0;"><tr>'
            . '<td style="border-radius:6px;background:#1a73e8;">'
            . '<a href="' . $escapedUrl . '" target="_blank" style="display:inline-block;padding:12px 24px;'
            . 'font-family:Arial,sans-serif;font-size:16px;font-weight:bold;color:#ffffff;text-decoration:none;'
            . 'border-radius:6px;">' . htmlspecialchars($buttonLabel, ENT_QUOTES, 'UTF-8') . '</a>'
            . '</td></tr></table>' . PHP_EOL
            . '<p style="font-size:12px;color:#666666;word-break:break-all;">'
            . '<a href="' . $escapedUrl . '" style="color:#666666;">' . $escapedUrl . '</a></p>' . PHP_EOL
            . '<p>';
        $parts = explode(self::URL_PLACEHOLDER, $template);
        $body = '';
        foreach ($parts as $index => $part) {
            if ($index > 0) {
                $body .= $button;
                $part = ltrim($part, " \t\r\n");
            }
            if ($index < count($parts) - 1) {
                $part = rtrim($part, " \t\r\n");
            }
            $body .= self::paragraphs($part);
        }
        return '<!DOCTYPE html>' . PHP_EOL
            . '<html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width"></head>'
            . PHP_EOL . '<body style="font-family:Arial,sans-serif;font-size:15px;line-height:1.5;color:#222222;">'
            . PHP_EOL . '<p>' . $body . '</p>' . PHP_EOL . '</body></html>' . PHP_EOL;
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
        $template = self::codeTemplate($template, $code);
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
