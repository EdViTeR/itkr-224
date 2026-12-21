// Never cache authenticated content, database-backed pages, or user photos.
self.addEventListener('install', event => self.skipWaiting());
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));
self.addEventListener('fetch', event => { /* network-only: server is source of truth */ });
