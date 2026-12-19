<?php

declare(strict_types=1);

namespace Seablast\Auth;

/**
 * @api
 * Strings MUST NOT start with SB to avoid unintended value collision
 */
class AuthConstant
{
    /** @var string string HTML email button background (#RRGGBB) */
    public const BUTTON_EMAIL_BACKGROUND_COLOR = 'AuthApp:BUTTON_EMAIL_BACKGROUND_COLOR';
    /** @var string string Label of the button in the HTML login email */
    public const BUTTON_EMAIL_LOGIN = 'AuthApp:BUTTON_EMAIL_LOGIN';
    /** @var string string Label of the button in the HTML registration email */
    public const BUTTON_EMAIL_REGISTRATION = 'AuthApp:BUTTON_EMAIL_REGISTRATION';
    /** @var string string HTML email button text (#RRGGBB) */
    public const BUTTON_EMAIL_TEXT_COLOR = 'AuthApp:BUTTON_EMAIL_TEXT_COLOR';
    /** @var string string Comma-separated exact frontend hostnames allowed for this deployment */
    public const CLOUDFLARE_TURNSTILE_HOSTNAMES = 'AuthApp:CLOUDFLARE_TURNSTILE_HOSTNAMES';
    /** @var string string Private Cloudflare Turnstile secret key */
    public const CLOUDFLARE_TURNSTILE_SECRET_KEY = 'AuthApp:CLOUDFLARE_TURNSTILE_SECRET_KEY';
    /** @var string string Public Cloudflare Turnstile site key */
    public const CLOUDFLARE_TURNSTILE_SITE_KEY = 'AuthApp:CLOUDFLARE_TURNSTILE_SITE_KEY';
    /** @var string int Maximum failed codes per account in 30 minutes */
    public const EMAIL_CODE_FAILURE_ACCOUNT_LIMIT = 'AuthApp:EMAIL_CODE_FAILURE_ACCOUNT_LIMIT';
    /** @var string int Maximum failed codes per application in 15 minutes */
    public const EMAIL_CODE_FAILURE_APP_LIMIT = 'AuthApp:EMAIL_CODE_FAILURE_APP_LIMIT';
    /** @var string int Maximum failed codes per IP in 15 minutes */
    public const EMAIL_CODE_FAILURE_IP_LIMIT = 'AuthApp:EMAIL_CODE_FAILURE_IP_LIMIT';
    /** @var string int Maximum new code emails per address in 15 minutes */
    public const EMAIL_CODE_REQUEST_ACCOUNT_LIMIT = 'AuthApp:EMAIL_CODE_REQUEST_ACCOUNT_LIMIT';
    /** @var string int Maximum new code emails per application in 15 minutes */
    public const EMAIL_CODE_REQUEST_APP_LIMIT = 'AuthApp:EMAIL_CODE_REQUEST_APP_LIMIT';
    /** @var string int Maximum new code emails per IP in 15 minutes */
    public const EMAIL_CODE_REQUEST_IP_LIMIT = 'AuthApp:EMAIL_CODE_REQUEST_IP_LIMIT';
    /** @var string string Facebook API version */
    public const FACEBOOK_API_VERSION = 'AuthApp:FACEBOOK_API_VERSION';
    /** @var string string Facebook App ID */
    public const FACEBOOK_APP_ID = 'AuthApp:FACEBOOK_APP_ID';
    /** @var string string Facebook App Secret */
    public const FACEBOOK_APP_SECRET = 'AuthApp:FACEBOOK_APP_SECRET';
    /** @var string bool Create/read Remember me cookie for long term login */
    public const FLAG_REMEMBER_ME_COOKIE = 'AuthApp:FLAG_REMEMBER_ME_COOKIE';
    /** @var string bool Social login custom button instead of native one */
    public const FLAG_SOCIAL_LOGIN_CUSTOM = 'AuthApp:FLAG_SOCIAL_LOGIN_CUSTOM';
    /** @var string bool Enable email login requests (default off). Protect public forms with Turnstile. */
    public const FLAG_USE_EMAIL_LOGIN = 'AuthApp:FLAG_USE_EMAIL_LOGIN';
    /** @var string bool Include a session-bound login code in email over HTTPS (default off) */
    public const FLAG_USE_EMAIL_LOGIN_CODE = 'AuthApp:FLAG_USE_EMAIL_LOGIN_CODE';
    /** @var string bool Use or not use a social login */
    public const FLAG_USE_SOCIAL_LOGIN = 'AuthApp:FLAG_USE_SOCIAL_LOGIN';
    /** @var string string Display name for the default sender email address */
    public const FROM_MAIL_NAME = 'AuthApp:SB:FROM_MAIL:NAME';
    /** @var string string Google Client ID */
    public const GOOGLE_CLIENT_ID = 'AuthApp:GOOGLE_CLIENT_ID';
    /** @var string string[] List of exact email domains allowed to register */
    public const REGISTRATION_ALLOWED_EMAIL_DOMAINS = 'AuthApp:REGISTRATION_ALLOWED_EMAIL_DOMAINS';
    /** @var string string Default Reply-To address of sent emails (a mailbox that someone reads) */
    public const REPLY_TO_MAIL_ADDRESS = 'AuthApp:REPLY_TO_MAIL_ADDRESS';
    /** @var string string A fully qualified URL for a social login success page (empty string = just reload) */
    public const SOCIAL_LOGIN_SUCCESS_URL = 'AuthApp:SOCIAL_LOGIN_SUCCESS_URL';
    /** @var string string Subject of login email */
    public const SUBJECT_EMAIL_LOGIN = 'AuthApp:SUBJECT_EMAIL_LOGIN';
    /** @var string string Subject of registration email */
    public const SUBJECT_EMAIL_REGISTRATION = 'AuthApp:SUBJECT_EMAIL_REGISTRATION';
    /** @var string string Text of login email (%URL% will be replaced by the login URL) */
    public const TEXT_EMAIL_LOGIN = 'AuthApp:TEXT_EMAIL_LOGIN';
    /** @var string string Text of registration email (%URL% will be replaced by the activation URL) */
    public const TEXT_EMAIL_REGISTRATION = 'AuthApp:TEXT_EMAIL_REGISTRATION';
    /** @var string string Route to the page where user can log in/log out */
    public const USER_ROUTE = 'AuthApp:USER_ROUTE';
}
