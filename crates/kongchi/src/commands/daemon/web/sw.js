/* Kongchi Console service worker.
 *
 * Responsibilities:
 *  - Cache the app shell so the console opens offline (nice-to-have, not a
 *    blocker for push). Assets are fetched network-first so a deploy lands
 *    immediately; the cache is only an offline fallback (PWA-1). The cache
 *    name is versioned and bumped per deploy that changes assets.
 *  - Only cache same-origin 200 responses whose content-type matches the
 *    asset kind, so a poisoned or mislabeled upstream body is never trusted
 *    (PWA-2).
 *  - Render Web Push notifications from the fixed payload shape
 *    { title, body, url? } defined in the run plan. Payload urls are
 *    validated to root-relative or same-origin http(s) before they can be
 *    navigated (PWA-3).
 *  - On notificationclick, focus (or open) a console window at the payload
 *    url, defaulting to "/".
 *  - Cap notification title/body text so an oversized push payload cannot
 *    bloat the notification UI (PWA-3).
 *
 * Served from root scope as /sw.js (registered by web/app.js). Keep this a
 * classic script (no import/export) so it parses under `node --check` and runs
 * as a classic service worker on iOS 16.4+ / iOS 26.
 */
'use strict';

/* Versioned cache name: bump on every deploy that changes app assets (or
 * wire a build hash here). The activate handler deletes foreign caches, so
 * upgraded clients never keep serving an old shell (PWA-1). */
var CACHE = 'kongchi-console-v2';

var APP_SHELL = [
  '/',
  '/manifest.webmanifest',
  '/assets/app.css',
  '/assets/app.js',
  '/assets/logo.svg',
  '/icons/icon-192.png',
  '/icons/icon-512.png',
  '/icons/icon-512-maskable.png',
  '/icons/apple-touch-icon.png',
];

/* Expected base content types (before ";" parameters) per asset kind,
 * matching what web.rs serves; used to reject mismatched bodies before
 * cache.put (PWA-2). */
var ASSET_CONTENT_TYPES = [
  { pattern: /\.js$/i, types: ['application/javascript', 'text/javascript', 'application/x-javascript'] },
  { pattern: /\.css$/i, types: ['text/css'] },
  { pattern: /\.svg$/i, types: ['image/svg+xml'] },
  { pattern: /\.png$/i, types: ['image/png'] },
  { pattern: /\.webmanifest$/i, types: ['application/manifest+json', 'application/json'] },
  { pattern: /\/$/, types: ['text/html'] },
];

function isCacheableAsset(pathname, contentType) {
  if (!contentType) return false;
  var baseType = String(contentType).split(';')[0].trim().toLowerCase();
  if (!baseType) return false;
  for (var i = 0; i < ASSET_CONTENT_TYPES.length; i += 1) {
    var entry = ASSET_CONTENT_TYPES[i];
    if (entry.pattern.test(pathname) && entry.types.indexOf(baseType) !== -1) {
      return true;
    }
  }
  return false;
}

/* Validate a push payload url (PWA-3): allow root-relative paths (single
 * leading slash) or absolute same-origin http(s) URLs; anything else
 * (foreign origin, custom protocol, protocol-relative "//host", junk) falls
 * back to "/". Returns a same-origin url string safe to navigate. */
function safeNotificationUrl(raw) {
  if (typeof raw !== 'string') return '/';
  var trimmed = raw.trim();
  if (!trimmed || trimmed.length > 1024) return '/';
  // Reject backslashes outright: the WHATWG URL parser normalizes "\" to
  // "/" for special schemes, so a root-relative path like "/\evil.com"
  // would otherwise navigate as the protocol-relative "//evil.com" and
  // slip past the single-leading-slash check below (PWA-3).
  if (trimmed.indexOf('\\') !== -1) return '/';
  if (trimmed.charAt(0) === '/' && trimmed.charAt(1) !== '/') return trimmed;
  try {
    var parsed = new URL(trimmed, self.location.origin);
    if (parsed.origin !== self.location.origin) return '/';
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '/';
    return parsed.pathname + parsed.search + parsed.hash;
  } catch (err) {
    return '/';
  }
}

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(CACHE).then(function (cache) {
      // Pre-cache each app-shell asset independently so one missing file
      // cannot fail install; push works regardless of cache completeness.
      // Only responses with an expected content-type are stored (PWA-2).
      return Promise.all(
        APP_SHELL.map(function (asset) {
          return fetch(asset)
            .then(function (response) {
              var assetUrl = new URL(asset, self.location.origin);
              if (
                response &&
                response.status === 200 &&
                response.type === 'basic' &&
                isCacheableAsset(assetUrl.pathname, response.headers.get('content-type'))
              ) {
                return cache.put(asset, response);
              }
              return undefined;
            })
            .catch(function () {});
        })
      );
    }).then(function () {
      return self.skipWaiting();
    })
  );
});

self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches
      .keys()
      .then(function (keys) {
        return Promise.all(
          keys.map(function (key) {
            if (key !== CACHE) return caches.delete(key);
            return undefined;
          })
        );
      })
      .then(function () {
        return self.clients.claim();
      })
  );
});

self.addEventListener('fetch', function (event) {
  var request = event.request;
  if (request.method !== 'GET') return;

  var url;
  try {
    url = new URL(request.url);
  } catch (err) {
    return;
  }
  if (url.origin !== self.location.origin) return;

  // API responses must stay fresh; never serve them from the cache.
  if (url.pathname.indexOf('/api/') === 0) {
    event.respondWith(fetch(request));
    return;
  }

  // Navigations: network first, fall back to the cached app shell offline.
  // Always resolve to a Response so respondWith never sees undefined.
  if (request.mode === 'navigate') {
    event.respondWith(
      fetch(request).catch(function () {
        return caches.match('/').then(function (cached) {
          if (cached) return cached;
          return new Response('Kongchi console is offline.', {
            status: 503,
            headers: { 'content-type': 'text/plain; charset=utf-8' },
          });
        });
      })
    );
    return;
  }

  // Assets: network first so deploys land immediately; the cache is only an
  // offline fallback. Only same-origin 200 responses with an expected
  // content-type are stored (PWA-1/PWA-2), so a poisoned upstream body
  // cannot persist in the cache.
  event.respondWith(
    fetch(request)
      .then(function (response) {
        if (
          response &&
          response.status === 200 &&
          response.type === 'basic' &&
          isCacheableAsset(url.pathname, response.headers.get('content-type'))
        ) {
          var clone = response.clone();
          event.waitUntil(
            caches.open(CACHE).then(function (cache) {
              return cache.put(request, clone);
            })
          );
        }
        return response;
      })
      .catch(function () {
        return caches.match(request).then(function (cached) {
          if (cached) return cached;
          return new Response('Kongchi console asset unavailable offline.', {
            status: 503,
            headers: { 'content-type': 'text/plain; charset=utf-8' },
          });
        });
      })
  );
});

self.addEventListener('push', function (event) {
  var title = 'Kongchi Console';
  var body = '';
  var url = '/';

  if (event.data) {
    var payload = null;
    try {
      payload = event.data.json();
    } catch (err) {
      payload = null;
    }
    if (payload && typeof payload === 'object') {
      if (typeof payload.title === 'string' && payload.title) title = payload.title;
      if (typeof payload.body === 'string') body = payload.body;
      // Validate before the url can reach notificationclick navigation
      // (PWA-3); invalid urls fall back to "/".
      if (typeof payload.url === 'string' && payload.url) url = safeNotificationUrl(payload.url);
    } else {
      try {
        body = event.data.text();
      } catch (err) {
        body = '';
      }
    }
  }

  /* Cap notification text lengths (V2-20): a hostile or oversized push
   * payload should not bloat the notification UI; OSes truncate well below
   * these limits anyway. Applies to both the JSON payload fields and the
   * raw-text fallback. */
  if (title.length > 120) title = title.slice(0, 120);
  if (body.length > 400) body = body.slice(0, 400);

  var options = {
    body: body,
    data: { url: url },
    icon: '/icons/icon-192.png',
    badge: '/icons/icon-192.png',
  };

  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener('notificationclick', function (event) {
  event.notification.close();

  // Re-validate on click as defense in depth: the push handler already
  // sanitized, but notification data should never be trusted blindly (PWA-3).
  var url = '/';
  if (event.notification.data && typeof event.notification.data.url === 'string' && event.notification.data.url) {
    url = safeNotificationUrl(event.notification.data.url);
  }

  event.waitUntil(
    clients
      .matchAll({ type: 'window', includeUncontrolled: true })
      .then(function (clientList) {
        for (var i = 0; i < clientList.length; i++) {
          var client = clientList[i];
          if ('focus' in client) {
            var nav =
              typeof client.navigate === 'function'
                ? client.navigate(url)
                : Promise.resolve();
            return Promise.resolve(nav).then(function () {
              return client.focus();
            });
          }
        }
        return clients.openWindow(url);
      })
  );
});