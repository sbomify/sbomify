import * as Sentry from "@sentry/browser";

declare global {
  interface Window {
    __SENTRY_CONFIG__?: {
      dsn: string;
      release: string;
    };
  }
}

// Links that let in whoever holds them. The same shapes as `logging_filters.py`,
// which does this for the access log and for the server's own reports: a new
// kind of secret link has to be added to both.
const TOKEN_QUERY_VALUE = /((?:^|[?&]|%(?:25)*3F|%(?:25)*26)token(?:=|%(?:25)*3D))(?:(?!%(?:25)*26)[^&\s"])*/gi;
const OAUTH_CALLBACK_QUERY =
  /((?:\/accounts\/(?:[\w.-]+\/){1,2}login|\/integrations\/oauth\/[\w.-]+)\/callback\/?\?)([^\s"#]*)/g;
const OAUTH_CALLBACK_PARAM = /((?:^|&)(?:code|state)=)[^&]*/g;
const SLASH = '(?:/|%(?:25)*2F)';
const SECRET_PATH_SEGMENT = new RegExp(
  `((?:accept_invite|onboarding${SLASH}unsubscribe|accounts${SLASH}confirm-email` +
    `|accounts${SLASH}password${SLASH}reset${SLASH}key|report${SLASH}(?:confirm|r))${SLASH})` +
    `(?!done${SLASH})(?:(?!%(?:25)*2F)[^/?&#\\s"])+`,
  'gi',
);

/** Replace the secret part of every link in a report, however deep it is. */
export function hideLinkSecrets<T>(value: T): T {
  if (typeof value === 'string') {
    return value
      .replace(TOKEN_QUERY_VALUE, '$1[redacted]')
      .replace(
        OAUTH_CALLBACK_QUERY,
        (_, address: string, query: string) => address + query.replace(OAUTH_CALLBACK_PARAM, '$1[redacted]'),
      )
      .replace(SECRET_PATH_SEGMENT, '$1[redacted]') as T;
  }
  if (Array.isArray(value)) {
    return value.map(hideLinkSecrets) as T;
  }
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, hideLinkSecrets(item)])) as T;
  }
  return value;
}

export function initSentry(): void {
  const config = window.__SENTRY_CONFIG__;

  if (!config?.dsn) {
    return; // Sentry disabled if no DSN provided
  }

  Sentry.init({
    dsn: config.dsn,
    release: config.release || undefined,
    // v11 replaced `sendDefaultPii` with per-category `dataCollection`. Every
    // category defaults to permissive when `dataCollection` is supplied, so
    // this reproduces `sendDefaultPii: true` while naming the one that matters
    // in the browser.
    dataCollection: { userInfo: true },
    beforeSend: ({ sdkProcessingMetadata, ...event }) => ({
      ...hideLinkSecrets(event),
      // The SDK's own live objects, which refer to each other in circles. It
      // drops them before sending.
      sdkProcessingMetadata,
    }),
  });
}

export { Sentry };
