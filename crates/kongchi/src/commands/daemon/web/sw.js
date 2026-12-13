/* Kongchi Console service worker.
 *
 * Responsibilities:
 *  - Cache the app shell so the console opens offline (nice-to-have, not a
 *    blocker for push).
 *  - Render Web Push notifications from the fixed payload shape
 *    { title, body, url? } defined in the run plan.
 *  - On notificationclick, focus (or open) a console window at the payload
 *    url, defaulting to "/".
 *
 * Served from root scope as /sw.js (registered by web/app.js). Keep this a
 * classic script (no import/export) so it parses under `node --check` and runs
 * as a classic service worker on iOS 16.4+ / iOS 26.
 */
'use strict';

var CACHE = 'kongchi-console-v1';

var APP_SHELL = [
  '/',
  '/manifest.webmanifest',
  '/assets/app.css',
  '/assets/app.js',
  '/assets/logo.svg',
  '/icons/icon-192.png',
  '/icons/icon-512.png',
  '/icons/apple-touch-icon.png',
];

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches
      .open(CACHE)
      .then(function (cache) {
        // Add each asset independently so one missing file cannot fail install;
        // push works regardless of cache completeness.
        return Promise.all(
          APP_SHELL.map(function (url) {
            return cache.add(url).catch(function () {});
          })
        );
      })
      .then(function () {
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
  if (request.mode === 'navigate') {
    event.respondWith(fetch(request).catch(function () {
      return caches.match('/');
    }));
    return;
  }

  // Assets: cache first, populate the cache from the network on a miss.
  event.respondWith(
    caches.match(request).then(function (cached) {
      if (cached) return cached;
      return fetch(request).then(function (response) {
        if (response && response.status === 200 && response.type === 'basic') {
          var clone = response.clone();
          event.waitUntil(
            caches.open(CACHE).then(function (cache) {
              return cache.put(request, clone);
            })
          );
        }
        return response;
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
      if (typeof payload.url === 'string' && payload.url) url = payload.url;
    } else {
      try {
        body = event.data.text();
      } catch (err) {
        body = '';
      }
    }
  }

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

  var url = '/';
  if (event.notification.data && typeof event.notification.data.url === 'string' && event.notification.data.url) {
    url = event.notification.data.url;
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