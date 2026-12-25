// Shows the notifications of SIL Explorer and opens the news when one is tapped. It keeps nothing and touches no request.
self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil((async () => {
    const pages = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    const page = pages.find((p) => new URL(p.url).pathname === "/nuggets") ?? pages[0];
    // A page that is open is only brought to the front: loading it again would stop what runs there.
    if (page) await page.focus();
    else await self.clients.openWindow("/nuggets");
  })());
});
